// SPDX-License-Identifier: Apache-2.0

//! The index entries of the crates adopted code follows, kept beside the
//! advisory snapshot (decision 0125; CONTRIBUTING section 10, "The
//! advisory snapshot").
//!
//! The yanked check of the versions adopted code follows (`cargo audit` of
//! [`crate::adopted::locked`]) reads crates.io's index entries of crates no fetch
//! of the workspace's brings. The advisories' refresh keeps them too, in a
//! cargo home of their own beside the database (`atomos-index`, whose
//! `registry` the deps stage links into a cargo home of the run's own,
//! where cargo audit takes its lock), fetched by cargo audit itself, so
//! that they are in the form it reads.
//!
//! - **Which crates**: those of every checkout a refresh was given, by name
//!   -- `atomos-index.lock`, a union, since a crate's entry holds all its
//!   versions; the timer, which has no checkout, refreshes the crates last
//!   recorded. A checkout whose declarations or pin cannot be read fails the
//!   refresh: what it adopts would go unkept, and a run that reads the
//!   snapshot would find out only in its deps stage.
//! - **Kept** means held by an entry in cargo's layout at the version
//!   followed ([`super::index::unkept`]), the one judgement the deps
//!   stage's skip, the snapshot's check given a checkout and this refresh
//!   share.
//! - **With which Rust**: cargo audit names the index's directory after
//!   cargo's version, so it runs with the release the checkout pins
//!   (`rust-toolchain.toml`), recorded in the same file for the timer,
//!   which runs where rustup names no default.
//! - **Replaced whole**: `atomos-index` is a link, replaced in one rename,
//!   so that a reader sees the old entries or the new; the entries before
//!   are kept for a reader still in them, older ones removed.
//! - **One refresh at a time** (`.atomos-refresh.lock`, waited for at most
//!   30 minutes): a sweep of one would remove the entries of another.
//!
//! The database is stamped before the entries are fetched: entries that
//! cannot be fetched fail the refresh, and leave the advisories current
//! all the same.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall_process::locked::{Locked, Untaken};
use atomos_syscall_process::replacement::{Existing, Name, moved};

use super::{Error, REFRESHING, last, written};
use crate::process::Program;

/// The cargo home holding the index entries, a link to the newest.
pub const INDEX: &str = "atomos-index";

/// The crates whose entries are kept, as a Cargo.lock, the Rust release
/// first.
pub const RECORDED: &str = "atomos-index.lock";

/// The lock a refresh holds while it runs, in the snapshot's place.
pub const REFRESH_LOCK: &str = ".atomos-refresh.lock";

/// How long a refresh waits for the one running before it gives up.
pub const REFRESH_WAIT: Duration = Duration::from_mins(30);

/// How often a waiting refresh asks for the lock again.
const POLL: Duration = Duration::from_millis(200);

/// The prefix of the recorded lock's first line, which names the release.
const RELEASE_LINE: &str = "# toolchain = ";

/// What a refresh of the advisories is given of the adopted crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Given {
    /// Nothing: the crates and the release recorded, as the timer
    /// refreshes them.
    Recorded,
    /// A checkout -- or a directory holding its members' manifests
    /// (`crates/**/Cargo.toml`) and its `rust-toolchain.toml` alone, as a
    /// gate host is handed another user's tree's, read as data: the versions its adopted code follows,
    /// as [`crate::adopted::locked`] writes them, and the Rust release it
    /// pins.
    Checkout(PathBuf),
}

/// A crate the entries are kept of, as a lock names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// Its version.
    pub version: String,
    /// Where it comes from.
    pub source: Option<String>,
    /// Its checksum.
    pub checksum: Option<String>,
}

/// The crates of a lock, by name and version: a lock may name a crate at
/// two versions -- two adopting crates that follow it at two, or one
/// followed and one only nearest below a commit -- and each is a version
/// whose entry is kept.
pub type Crates = BTreeMap<(String, String), Pinned>;

atomos_error::error! {
    /// Why a checkout gives a refresh no adopted crates or no Rust release.
    #[derive(Debug)]
    pub enum Unpinned {
        /// The checkout's record of adopted code could not be read.
        #[error("the checkout's adopted code could not be read")]
        Unrecorded(#[source] crate::adopted::Error),
        /// `rust-toolchain.toml` pins no release, or says more than the one
        /// reader of the pin reads: why, as it says it. A file not there, or
        /// not read, names none.
        #[error("{} pins no release", pins.display())]
        Unreleased {
            /// The file.
            pins: PathBuf,
            /// Why the reader refused it.
            #[source]
            why: atomos_toolchain_file::Malformed,
        },
    }
}

/// The crates `text`, a Cargo.lock, names, as the workspace's one reader of
/// a lock reads them ([`atomos_cargo::lock`]).
///
/// # Errors
///
/// [`atomos_cargo::lock::Malformed`]: a line cargo would not write -- a
/// field another's declaration filled with what cargo would have escaped
/// among them -- or a package without its name or version.
pub fn packages(text: &str) -> Result<Crates, atomos_cargo::lock::Malformed> {
    Ok(atomos_cargo::lock::read(text)?
        .packages
        .into_iter()
        .map(|package| {
            (
                (package.name, package.version.clone()),
                Pinned {
                    version: package.version,
                    source: package.source,
                    checksum: package.checksum,
                },
            )
        })
        .collect())
}

/// The crates whose entries a refresh keeps: those `recorded` and those
/// `given`, by name -- where both name a crate, the versions given in place
/// of every version recorded.
#[must_use]
pub fn merged(recorded: &Crates, given: &Crates) -> Crates {
    let named: std::collections::BTreeSet<&str> =
        given.keys().map(|(name, _)| name.as_str()).collect();
    let mut crates: Crates = recorded
        .iter()
        .filter(|((name, _), _)| !named.contains(name.as_str()))
        .map(|(key, pinned)| (key.clone(), pinned.clone()))
        .collect();
    crates.extend(
        given
            .iter()
            .map(|(key, pinned)| (key.clone(), pinned.clone())),
    );
    crates
}

/// `crates` written as a Cargo.lock, in the order of their names and versions, each
/// field [`crate::adopted::quoted`], the `release` they are fetched with its
/// first line where one is named.
#[must_use]
pub fn lock_of(crates: &Crates, release: Option<&str>) -> String {
    let mut text = String::new();
    if let Some(release) = release {
        let _ = writeln!(text, "{RELEASE_LINE}\"{release}\"");
    }
    text.push_str("version = 4\n");
    for ((name, _), pinned) in crates {
        let _ = write!(
            text,
            "\n[[package]]\nname = {}\nversion = {}\n",
            crate::adopted::quoted(name),
            crate::adopted::quoted(&pinned.version)
        );
        for (key, value) in [("source", &pinned.source), ("checksum", &pinned.checksum)] {
            if let Some(value) = value {
                let _ = writeln!(text, "{key} = {}", crate::adopted::quoted(value));
            }
        }
    }
    text
}

/// The Rust release the recorded lock `text` names on its first line.
#[must_use]
pub fn release_of(text: &str) -> Option<String> {
    let named = text.lines().next()?.strip_prefix(RELEASE_LINE)?;
    let release = named.strip_prefix('"')?.strip_suffix('"')?;
    atomos_toolchain_file::is_release(release).then(|| release.to_owned())
}

/// The lock `REFRESH_LOCK` in `place`, held by this process once no other
/// refresh holds it, asked again every 200 ms for at most `wait`: let go
/// the moment it is dropped (§5d rule 42).
///
/// # Errors
///
/// It could not be opened, the kernel refused it, or another refresh held
/// it past `wait`.
#[expect(
    clippy::disallowed_methods,
    reason = "the snapshot's lock file, opened to be held and never written: no state written (§5d rule 52)"
)]
pub fn alone(place: &Path, wait: Duration) -> Result<Locked, Error> {
    let path = place.join(REFRESH_LOCK);
    let unlocked = |source| Error::Written {
        path: path.clone(),
        source,
    };
    let mut file = File::options()
        .append(true)
        .create(true)
        .open(&path)
        .map_err(unlocked)?;
    let began = Instant::now();
    loop {
        file = match Locked::try_exclusive(file) {
            Ok(locked) => return Ok(locked),
            Err(Untaken::Held(again)) if began.elapsed() < wait => again,
            Err(untaken) => {
                return Err(Error::Untaken {
                    path,
                    wait,
                    untaken,
                });
            }
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the refresh's lock, every POLL until the wait is spent; the event would be the holder's end, a blocking lock taken on a thread of its own and waited for within the wait"
        )]
        std::thread::sleep(POLL);
    }
}

/// What a checkout gives a refresh: the versions its adopted code follows,
/// as [`crate::adopted::locked`] writes them, and the Rust release its
/// `rust-toolchain.toml` pins -- or why it gives none.
///
/// # Errors
///
/// [`Unpinned`]: the checkout's record of adopted code could not be read,
/// or no release is pinned.
pub fn pinned(checkout: &Path) -> Result<(String, String), Unpinned> {
    let pins = checkout.join("rust-toolchain.toml");
    let release = atomos_toolchain_file::read(&std::fs::read_to_string(&pins).unwrap_or_default());
    let lock = crate::adopted::locked(checkout).map_err(Unpinned::Unrecorded)?;
    let release = release.map_err(|why| Unpinned::Unreleased { pins, why })?;
    Ok((lock, release))
}

/// The lock a refresh asks for: the one `recorded`, merged with the crates
/// and the release `given` names -- none where nothing is recorded and no
/// checkout gave any -- and whether that changed it.
fn lock_asked(
    recorded: &Path,
    given: Option<(&str, &str)>,
) -> Result<(Option<String>, bool), Error> {
    // No record yet is no lock to read: none was written, and nothing is
    // kept by it.
    let text = match std::fs::read_to_string(recorded) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(Error::Written {
                path: recorded.to_owned(),
                source,
            });
        }
    };
    let Some((lock, release)) = given else {
        return Ok((text, false));
    };
    let kept = match &text {
        Some(text) => packages(text)
            .map_err(|why| Error::Unfit(format!("{} is no lock: {why}", recorded.display())))?,
        None => Crates::new(),
    };
    let crates = merged(
        &kept,
        &packages(lock).map_err(|why| Error::Unfit(format!("the lock given is no lock: {why}")))?,
    );
    let new = lock_of(&crates, Some(release));
    let changed = text.as_deref() != Some(new.as_str());
    Ok((Some(new), changed))
}

/// What a refresh says of the record `recorded` that names no crate: the
/// checkout `given` follows no crates.io release, or none was given yet.
fn unfollowed(recorded: &Path, given: bool) -> String {
    if given {
        format!(
            "no crate's index entries are kept ({}): the checkout given follows no crates.io release",
            recorded.display()
        )
    } else {
        format!(
            "no crate's index entries are kept yet ({}): refresh once with a checkout",
            recorded.display()
        )
    }
}

/// The index entries kept anew in `place` for `database`'s refresh: the
/// crates recorded, merged first with those and the release `given` names
/// where a checkout gave them, fetched by `audit` -- cargo audit, run with
/// the release recorded -- into a cargo home of their own, then made
/// [`INDEX`] once each version is held by its entry
/// ([`super::index::unkept`]). The crates and the release a checkout gave
/// are recorded only then: a version no fetch brings -- one not published,
/// a name that is no crate's -- is never kept in the record to fail every
/// refresh after it, the timer's among them. Called with [`REFRESH_LOCK`]
/// held, it first removes what a refresh killed before it ended left
/// beside the record. What a person is told, a line each.
///
/// # Errors
///
/// The record could not be read or written, names no release, or the
/// entries could not be fetched -- each crate and version without its
/// entry named, the record and the link left as they were.
pub fn refresh(
    place: &Path,
    database: &Path,
    given: Option<(&str, &str)>,
    audit: &Program,
) -> Result<Vec<String>, Error> {
    swept(place);
    let recorded = place.join(RECORDED);
    let unread = |why: atomos_cargo::lock::Malformed| {
        Error::Unfit(format!("{} is no lock: {why}", recorded.display()))
    };
    let (text, changed) = lock_asked(&recorded, given)?;
    let Some(text) = text else {
        return Ok(vec![unfollowed(&recorded, false)]);
    };
    let crates = packages(&text).map_err(unread)?;
    if crates.is_empty() {
        if changed {
            written(&recorded, &text)?;
        }
        return Ok(vec![unfollowed(&recorded, given.is_some())]);
    }
    let release = release_of(&text).ok_or_else(|| {
        Error::Unfit(format!(
            "{} names no Rust release to fetch with: refresh once with a checkout",
            recorded.display()
        ))
    })?;
    let home = tempfile::Builder::new()
        .prefix(&format!(".{INDEX}-"))
        .tempdir_in(place)
        .map_err(|source| Error::Written {
            path: place.to_owned(),
            source,
        })?
        .keep();
    // The lock cargo audit reads: the record, or the one a checkout changed,
    // beside it until its entries are fetched.
    let asked = if changed {
        let beside = place.join(format!(".{RECORDED}.{}", std::process::id()));
        if let Err(source) = std::fs::write(&beside, &text) {
            let _ = std::fs::remove_dir_all(&home);
            return Err(Error::Written {
                path: beside,
                source,
            });
        }
        beside
    } else {
        recorded.clone()
    };
    let fetched = audit
        .clone()
        .arg("audit")
        .arg("--db")
        .arg(database)
        .arg("--file")
        .arg(&asked)
        .env("CARGO_HOME", &home)
        .under_release(&release)
        .output(REFRESHING);
    let missing = super::index::unkept(
        crates
            .keys()
            .map(|(name, version)| (name.as_str(), version.as_str())),
        &home.join("registry"),
    );
    if !missing.is_empty() {
        let _ = std::fs::remove_dir_all(&home);
        if changed {
            let _ = std::fs::remove_file(&asked);
        }
        let said = match fetched {
            Ok(said) if last(&said.errors).is_empty() => {
                format!(
                    "it ended with status {} and said nothing",
                    said.exit.status()
                )
            }
            Ok(said) => last(&said.errors),
            Err(error) => atomos_error::said(&error),
        };
        return Err(Error::Unfit(format!(
            "the index entries of {} could not be fetched (cargo audit: {said})",
            super::index::said(&missing)
        )));
    }
    if changed {
        moved(
            Name::path(&asked),
            Name::path(&recorded),
            Existing::Replaced,
        )
        .map_err(|source| {
            let _ = std::fs::remove_dir_all(&home);
            Error::Written {
                path: recorded.clone(),
                source,
            }
        })?;
    }
    linked(place, &home)?;
    Ok(vec![format!(
        "the index entries of {} crate(s) refreshed ({})",
        crates.len(),
        place.join(INDEX).display()
    )])
}

/// What a refresh of `place` killed before it ended left there -- a lock it
/// asked for (`.atomos-index.lock.<pid>`), a link not yet renamed
/// (`.atomos-index.<pid>`), a record or a stamp half written
/// (`atomos-index.<pid>.part`, `atomos-refreshed.<pid>.part`), the crate the
/// database was fetched with (`.fetching-<pid>/`) -- removed: with
/// [`REFRESH_LOCK`] held, no other refresh is writing one, and this one's
/// own are gone by now. The cargo homes it left are swept once a refresh
/// links its own ([`linked`]).
fn swept(place: &Path) {
    let (beside, record, stamp) = (
        format!(".{INDEX}."),
        format!("{INDEX}."),
        format!("{}.", super::STAMP),
    );
    for entry in std::fs::read_dir(place).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let directory = entry.file_type().is_ok_and(|kind| kind.is_dir());
        let part = Path::new(&name)
            .extension()
            .is_some_and(|extension| extension == "part")
            && (name.starts_with(&record) || name.starts_with(&stamp));
        if directory && name.starts_with(".fetching-") {
            let _ = std::fs::remove_dir_all(entry.path());
        } else if !directory && (name.starts_with(&beside) || part) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// `home` made [`INDEX`] in `place`, readable by every user of the
/// machine: a link written beside it and renamed over it, so that a reader
/// sees the old entries or the new; the entries the link named before kept,
/// older ones removed.
fn linked(place: &Path, home: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let fail = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Written { path, source }
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the entries' home this refresh just made, opened to every reader"
    )]
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o755)).map_err(fail(home))?;
    let link = place.join(INDEX);
    let previous = std::fs::canonicalize(&link).ok();
    let beside = place.join(format!(".{INDEX}.{}", std::process::id()));
    let name = home.file_name().map_or_else(PathBuf::new, PathBuf::from);
    std::os::unix::fs::symlink(&name, &beside).map_err(fail(&link))?;
    // A link made beside it, moved over the old one (§5d rule 52).
    moved(Name::path(&beside), Name::path(&link), Existing::Replaced).map_err(fail(&link))?;
    let kept = [std::fs::canonicalize(home).ok(), previous];
    for entry in std::fs::read_dir(place).into_iter().flatten().flatten() {
        let path = entry.path();
        let stale = entry
            .file_name()
            .to_string_lossy()
            .starts_with(&format!(".{INDEX}-"))
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && !kept.contains(&std::fs::canonicalize(&path).ok());
        if stale {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{Crates, Pinned, alone, lock_of, merged, packages, pinned, refresh, release_of};
    use crate::process::Program;

    /// crates.io's source, as a lock writes it.
    const CRATES: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// A lock of one crate of crates.io.
    fn lock(name: &str, version: &str) -> String {
        format!(
            "version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{CRATES}\"\n"
        )
    }

    /// cargo audit as the tests' own: the entry of every crate of the lock
    /// `--file` names under `CARGO_HOME`, where cargo keeps it for its
    /// name and in cargo's layout, holding the version the lock names --
    /// for a crate named `stale`, another, as an index fetched before the
    /// version was published holds; and the release it ran with and whether
    /// rustup may install one; or, where the lock names `offline`, none and
    /// a failure; where it names `vanishing`, the lock removed after the
    /// fetch, as one another hand took.
    const AUDIT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = --file ] && lock=$2; shift; done
if grep -q '"offline"' "$lock"; then echo "error: couldn't fetch the index" >&2; exit 1; fi
echo "$RUSTUP_TOOLCHAIN $RUSTUP_AUTO_INSTALL" >"$CARGO_HOME/release"
cache="$CARGO_HOME/registry/index/index.crates.io-1949cf8c6b5b557f/.cache"
awk -F '"' '/^name = /{name=$2} /^version = "/{print name, $2}' "$lock" | while read -r name version; do
    [ "$name" = stale ] && version=0.0.0
    case ${#name} in
        1|2) at=${#name}/$name ;;
        3) at=3/$(printf %.1s "$name")/$name ;;
        *) at=$(printf %.2s "$name")/$(printf %s "$name" | cut -c3-4)/$name ;;
    esac
    mkdir -p "$cache/${at%/*}" && printf '\003\002\000\000\000r\000%s\000{}\000' "$version" >"$cache/$at"
done
if grep -q '"vanishing"' "$lock"; then rm -f "$lock"; fi
"#;

    /// The entries' directories a refresh left in `place`, by name.
    fn entries(place: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(place)
            .expect("read")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".atomos-index-"))
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-CI-1, REQ-CI-651. Technique: partition, decision-table
    /// -- a lock merged into none, a crate added beside one recorded, a
    /// version given over one recorded, two versions of one crate given
    /// over one recorded; a package's fields; fields that hold quotes and
    /// line breaks. Oracle: specification -- a union by name, the versions
    /// given in place of those recorded, each version kept, written in the
    /// order of the names, each field its own value.
    #[test]
    fn the_crates_kept_are_a_union_by_name_the_given_version_winning() {
        let read = |text: &str| packages(text).expect("a lock");
        let kept = |crates: &Crates| {
            crates
                .keys()
                .map(|(name, version)| format!("{name} {version}"))
                .collect::<Vec<_>>()
        };
        let both = format!("{}{}", lock("rug", "1.28.0"), &lock("rug", "1.9.0")[11..]);
        let merges = [
            ("version = 4\n", lock("rug", "1.28.0"), vec!["rug 1.28.0"]),
            (
                &*lock("rug", "1.27.0"),
                lock("calloop", "0.14.3"),
                vec!["calloop 0.14.3", "rug 1.27.0"],
            ),
            (
                &*lock("rug", "1.27.0"),
                lock("rug", "1.28.0"),
                vec!["rug 1.28.0"],
            ),
            (
                &*format!(
                    "{}{}",
                    lock("rug", "1.27.0"),
                    &lock("calloop", "0.14.3")[11..]
                ),
                both,
                vec!["calloop 0.14.3", "rug 1.28.0", "rug 1.9.0"],
            ),
        ];
        for (recorded, given, wanted) in merges {
            let crates = merged(&read(recorded), &read(&given));
            assert_eq!(kept(&crates), wanted);
            // Written and read again, the same crates.
            assert_eq!(read(&lock_of(&crates, None)), crates);
        }
        // A checksum is kept; a package without a name or a version is
        // refused by the one reader of a lock.
        let crates = read(
            "version = 4\n\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\nchecksum = \"00ff\"\n",
        );
        assert_eq!(
            crates.into_iter().collect::<Vec<_>>(),
            [(
                ("b".to_owned(), "2.0.0".to_owned()),
                Pinned {
                    version: "2.0.0".to_owned(),
                    source: None,
                    checksum: Some("00ff".to_owned())
                }
            )]
        );
        for nameless in [
            "version = 4\n\n[[package]]\nversion = \"1.0.0\"\n",
            "version = 4\n\n[[package]]\nname = \"a\"\n",
        ] {
            assert_eq!(
                packages(nameless),
                Err(atomos_cargo::lock::Malformed::Unnamed(4)),
                "{nameless:?}"
            );
        }
        assert_eq!(
            packages("[[package]\n"),
            Err(atomos_cargo::lock::Malformed::Line(1))
        );
        assert_eq!(read("version = 4\n"), Crates::new());
        // A field of another's declaration, whatever it holds, is written
        // as a value of its own; read again, the one reader of a lock
        // refuses what cargo would have escaped: no crate of it is kept.
        let hostile: Crates = [(
            (
                "rug\" #\nversion = \"9".to_owned(),
                "1.0.0\"\n[[package]]".to_owned(),
            ),
            Pinned {
                version: "1.0.0\"\n[[package]]".to_owned(),
                source: Some("'".to_owned()),
                checksum: Some("x\\y".to_owned()),
            },
        )]
        .into();
        let written = lock_of(&hostile, Some("1.100.1"));
        assert!(packages(&written).is_err(), "{written}");
    }

    /// Verifies: REQ-CI-2. Technique: boundary values over the first
    /// line's form. Oracle: specification -- `# toolchain = "x.y.z"`, three
    /// numbers, on the first line alone.
    #[test]
    fn the_release_is_the_recorded_lock_s_first_line() {
        let crates = packages(&lock("rug", "1.28.0")).expect("a lock");
        let written = lock_of(&crates, Some("1.100.1"));
        assert!(
            written.starts_with("# toolchain = \"1.100.1\"\nversion = 4\n"),
            "{written}"
        );
        assert_eq!(release_of(&written), Some("1.100.1".to_owned()));
        for text in [
            "",
            "version = 4\n# toolchain = \"1.100.1\"\n",
            "# toolchain = \"1.100\"\n",
            "# toolchain = 1.100.1\n",
            "# toolchain = \"1.100.1\n",
            "# toolchain = \" 1.100.1\"\n",
        ] {
            assert_eq!(release_of(text), None, "{text:?}");
        }
    }

    /// Verifies: REQ-CI-3. Technique: scenario. Oracle: specification (nothing to keep said
    /// both times, its release recorded once and the record standing as it was).
    ///
    /// The steps: a checkout that follows no crates.io release given twice.
    #[test]
    fn a_checkout_that_follows_no_release_keeps_nothing_and_its_record_stands() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        std::fs::create_dir_all(&place).expect("made");
        let audit_file = directory.path().join("cargo-audit");
        atomos_testkit::executable::write(&audit_file, AUDIT, 0o755);
        let audit = Program::new(&audit_file);
        let database = place.join("advisory-db-0123");
        for _ in 0..2 {
            let said = refresh(
                &place,
                &database,
                Some(("version = 4\n", "1.100.1")),
                &audit,
            )
            .expect("nothing to keep");
            assert_eq!(
                said,
                [format!(
                    "no crate's index entries are kept ({}): the checkout given follows no \
                     crates.io release",
                    place.join("atomos-index.lock").display()
                )]
            );
        }
        assert_eq!(
            std::fs::read_to_string(place.join("atomos-index.lock")).expect("recorded"),
            "# toolchain = \"1.100.1\"\nversion = 4\n"
        );
        assert_eq!(entries(&place), Vec::<String>::new(), "nothing fetched");
    }

    /// Verifies: REQ-CI-3. Technique: scenario -- a checkout's crates
    /// fetched and recorded, the recorded ones again, a newer checkout's,
    /// the same again. Oracle: specification -- nothing to keep said, the
    /// entries kept where cargo keeps them and fetched with the release
    /// pinned, the link replaced whole, the entries before it kept and
    /// older ones removed, a record the same lock gives not written anew.
    #[test]
    fn the_entries_are_fetched_with_the_release_and_replaced_whole() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        std::fs::create_dir_all(&place).expect("made");
        let audit_file = directory.path().join("cargo-audit");
        atomos_testkit::executable::write(&audit_file, AUDIT, 0o755);
        let audit = Program::new(&audit_file);
        let database = place.join("advisory-db-0123");
        let link = || {
            std::fs::read_link(place.join("atomos-index"))
                .expect("a link")
                .to_string_lossy()
                .into_owned()
        };
        // Nothing recorded, nothing given: nothing to keep, no failure.
        let said = refresh(&place, &database, None, &audit).expect("nothing to keep");
        assert_eq!(
            said,
            [format!(
                "no crate's index entries are kept yet ({}): refresh once with a checkout",
                place.join("atomos-index.lock").display()
            )]
        );
        // A checkout's crates, with its release.
        let given = format!(
            "{}{}",
            lock("rug", "1.28.0"),
            &lock("calloop", "0.14.3")[11..]
        );
        let said = refresh(&place, &database, Some((&given, "1.100.1")), &audit).expect("kept");
        assert_eq!(
            said,
            [format!(
                "the index entries of 2 crate(s) refreshed ({})",
                place.join("atomos-index").display()
            )]
        );
        let first = link();
        let cache = "atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache";
        assert_eq!(
            super::super::index::read(
                &std::fs::read(place.join(cache).join("ca/ll/calloop")).expect("read")
            ),
            Ok(["0.14.3".to_owned()].into()),
            "kept where cargo keeps it, in its layout"
        );
        assert_eq!(
            std::fs::read_to_string(place.join("atomos-index/release")).expect("read"),
            "1.100.1 0\n",
            "fetched with the release pinned, and none installed on the way"
        );
        assert_eq!(entries(&place), std::slice::from_ref(&first));
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(place.join(&first))
                .expect("read")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755, "readable by every user");
        }
        // The recorded ones again: a new link, the one before kept.
        refresh(&place, &database, None, &audit).expect("kept again");
        let second = link();
        assert_ne!(second, first);
        let mut both = vec![first.clone(), second.clone()];
        both.sort();
        assert_eq!(entries(&place), both);
        // A crate more and a newer release: older entries go.
        refresh(
            &place,
            &database,
            Some((&lock("rug", "1.29.0"), "1.101.0")),
            &audit,
        )
        .expect("kept");
        let third = link();
        let recorded = std::fs::read_to_string(place.join("atomos-index.lock")).expect("read");
        assert!(
            recorded.starts_with("# toolchain = \"1.101.0\"\n")
                && recorded.contains("name = \"calloop\"\nversion = \"0.14.3\"")
                && recorded.contains("name = \"rug\"\nversion = \"1.29.0\""),
            "{recorded}"
        );
        let mut last = vec![second, third.clone()];
        last.sort();
        assert_eq!(entries(&place), last);
        // The same lock again: the record as it was, never written anew.
        let inode = || {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(place.join("atomos-index.lock"))
                .expect("read")
                .ino()
        };
        let before = inode();
        refresh(
            &place,
            &database,
            Some((&lock("rug", "1.29.0"), "1.101.0")),
            &audit,
        )
        .expect("kept");
        assert_eq!(inode(), before, "the record is not written anew");
        assert_eq!(
            std::fs::read_to_string(place.join("atomos-index.lock")).expect("read"),
            recorded
        );
    }

    /// Verifies: REQ-CI-3. Technique: fault-injection, partition -- a
    /// refresh killed between writing the lock it asks for, the link beside
    /// the index, the record or the stamp, and renaming it, or while it
    /// fetched the database (`timeout` ends one so). Oracle: specification
    /// -- the next refresh, holding the lock, removes each, and nothing else.
    #[test]
    fn what_a_killed_refresh_left_beside_the_record_the_next_removes() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        std::fs::create_dir_all(place.join(".atomos-index-kept")).expect("made");
        std::fs::write(place.join(".atomos-index.lock.4242"), "version = 4\n").expect("written");
        std::os::unix::fs::symlink(".atomos-index-kept", place.join(".atomos-index.4243"))
            .expect("linked");
        std::fs::write(place.join("atomos-index.4244.part"), "").expect("written");
        std::fs::write(place.join("atomos-refreshed.4245.part"), "").expect("written");
        std::fs::create_dir_all(place.join(".fetching-4246/src")).expect("made");
        std::fs::write(place.join("atomos-index.lock.other"), "").expect("written");
        let audit = Program::new(directory.path().join("cargo-audit"));
        refresh(&place, &place.join("advisory-db-0123"), None, &audit).expect("nothing to keep");
        let mut left: Vec<String> = std::fs::read_dir(&place)
            .expect("read")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, [".atomos-index-kept", "atomos-index.lock.other"]);
    }

    /// Verifies: REQ-CI-3. Technique: fault injection -- the lock a
    /// checkout changed cannot be laid beside the record (a directory holds
    /// its name), or is gone when its entries are fetched. Oracle:
    /// specification -- the refresh fails naming the file, its cargo home
    /// removed, the record and the link as they were.
    #[test]
    fn a_lock_that_cannot_be_laid_beside_the_record_or_renamed_fails_the_refresh() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        let beside = place.join(format!(".atomos-index.lock.{}", std::process::id()));
        std::fs::create_dir_all(&beside).expect("made");
        let audit_file = directory.path().join("cargo-audit");
        atomos_testkit::executable::write(&audit_file, AUDIT, 0o755);
        let audit = Program::new(&audit_file);
        let database = place.join("advisory-db-0123");
        let failed = refresh(
            &place,
            &database,
            Some((&lock("rug", "1.29.0"), "1.101.0")),
            &audit,
        )
        .expect_err("no lock beside the record");
        assert!(
            atomos_error::said(&failed)
                .starts_with(&format!("{} could not be written: ", beside.display())),
            "{}",
            atomos_error::said(&failed)
        );
        assert_eq!(entries(&place), Vec::<String>::new(), "no cargo home left");
        assert!(
            !place.join("atomos-index.lock").exists(),
            "nothing recorded"
        );
        std::fs::remove_dir(&beside).expect("removed");
        let failed = refresh(
            &place,
            &database,
            Some((&lock("vanishing", "1.0.0"), "1.101.0")),
            &audit,
        )
        .expect_err("the lock gone before its rename");
        assert!(
            atomos_error::said(&failed).starts_with(&format!(
                "{} could not be written: ",
                place.join("atomos-index.lock").display()
            )),
            "{}",
            atomos_error::said(&failed)
        );
        assert_eq!(entries(&place), Vec::<String>::new(), "no cargo home left");
        assert!(
            !place.join("atomos-index.lock").exists(),
            "nothing recorded"
        );
        assert!(!place.join("atomos-index").exists(), "nothing linked");
    }

    /// Verifies: REQ-CI-3, REQ-CI-648. Technique: fault injection -- a
    /// fetch that brings no entry, one whose entry lacks the version
    /// followed, a cargo audit that cannot be started. Oracle:
    /// specification -- each crate and version without its entry named,
    /// the link and the entries left as they were.
    #[test]
    fn a_fetch_that_brings_no_entry_fails_naming_each_crate_and_leaves_the_link() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path().join("advisory-dbs");
        std::fs::create_dir_all(&place).expect("made");
        let audit_file = directory.path().join("cargo-audit");
        atomos_testkit::executable::write(&audit_file, AUDIT, 0o755);
        let audit = Program::new(&audit_file);
        // An entry fetched without the version followed: named, no link.
        let fresh = directory.path().join("fresh");
        std::fs::create_dir_all(&fresh).expect("made");
        let failed = refresh(
            &fresh,
            &fresh.join("advisory-db-0123"),
            Some((&lock("stale", "1.0.0"), "1.101.0")),
            &audit,
        )
        .expect_err("not that version");
        assert_eq!(
            atomos_error::said(&failed),
            "the index entries of stale 1.0.0 could not be fetched (cargo audit: it ended with status 0 and said nothing)"
        );
        assert!(!fresh.join("atomos-index").exists(), "nothing linked");
        let database = place.join("advisory-db-0123");
        let link = || std::fs::read_link(place.join("atomos-index")).expect("a link");
        let given = format!(
            "{}{}",
            lock("rug", "1.28.0"),
            &lock("calloop", "0.14.3")[11..]
        );
        refresh(&place, &database, Some((&given, "1.100.1")), &audit).expect("kept");
        let third = link();
        let last = entries(&place);
        // A fetch that brings no entry: each crate named, the link left.
        let failed = refresh(
            &place,
            &database,
            Some((&lock("offline", "1.0.0"), "1.101.0")),
            &audit,
        )
        .expect_err("no entry");
        assert_eq!(
            atomos_error::said(&failed),
            "the index entries of calloop 0.14.3, offline 1.0.0, rug 1.28.0 could not be fetched (cargo audit: error: couldn't fetch the index)"
        );
        assert_eq!(link(), third);
        assert_eq!(entries(&place), last);
        // What the failed fetch was given is not recorded: the record, and
        // what each refresh after it fetches, are as they were.
        let recorded = std::fs::read_to_string(place.join("atomos-index.lock")).expect("read");
        assert!(
            recorded.starts_with("# toolchain = \"1.100.1\"\n") && !recorded.contains("offline"),
            "{recorded}"
        );
        let beside: Vec<String> = std::fs::read_dir(&place)
            .expect("read")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".atomos-index.lock."))
            .collect();
        assert_eq!(beside, Vec::<String>::new(), "the lock beside it is gone");
        refresh(&place, &database, None, &audit).expect("the recorded ones, fetched");
        let fourth = link();
        assert_ne!(fourth, third);
        // cargo audit that cannot be started: named.
        let failed = refresh(
            &place,
            &database,
            None,
            &Program::new(directory.path().join("none")),
        )
        .expect_err("no program");
        assert!(
            atomos_error::said(&failed).starts_with(
                "the index entries of calloop 0.14.3, rug 1.28.0 could not be fetched (cargo \
                 audit: "
            ),
            "{}",
            atomos_error::said(&failed)
        );
        // Entries that are gone before they are linked: named, the link left.
        let gone = place.join(".atomos-index-gone");
        let failed = super::linked(&place, &gone).expect_err("nothing to link");
        assert!(
            atomos_error::said(&failed)
                .starts_with(&format!("{} could not be written: ", gone.display())),
            "{}",
            atomos_error::said(&failed)
        );
        assert_eq!(link(), fourth);
    }

    /// Verifies: REQ-CI-2, REQ-CI-3. Technique: equivalence partitioning
    /// over the record -- no release, no TOML, unreadable -- and over the
    /// lock given. Oracle: specification -- each refused, saying what.
    #[test]
    fn a_record_without_a_release_or_out_of_form_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path();
        let audit = Program::new("cargo-audit");
        let database = place.join("advisory-db-0123");
        let recorded = place.join("atomos-index.lock");
        std::fs::write(&recorded, lock("rug", "1.28.0")).expect("written");
        let said = |given: Option<(&str, &str)>| {
            atomos_error::said(&refresh(place, &database, given, &audit).expect_err("refused"))
        };
        assert_eq!(
            said(None),
            format!(
                "{} names no Rust release to fetch with: refresh once with a checkout",
                recorded.display()
            )
        );
        assert!(
            said(Some(("[[package]\n", "1.1.1"))).starts_with("the lock given is no lock: "),
            "a lock given out of form"
        );
        std::fs::write(&recorded, "[[package]\n").expect("written");
        assert!(
            said(None).starts_with(&format!("{} is no lock: ", recorded.display())),
            "a record out of form"
        );
        assert!(
            said(Some((&lock("rug", "1.0.0"), "1.1.1")))
                .starts_with(&format!("{} is no lock: ", recorded.display()))
        );
        std::fs::remove_file(&recorded).expect("removed");
        std::fs::create_dir(&recorded).expect("made");
        assert!(
            said(None).starts_with(&format!("{} could not be written: ", recorded.display())),
            "a record that cannot be read"
        );
        // A place the entries' home cannot be made in: closed to writing.
        std::fs::remove_dir(&recorded).expect("removed");
        let closed = place.join("closed");
        std::fs::create_dir(&closed).expect("made");
        std::fs::write(
            closed.join("atomos-index.lock"),
            lock_of(
                &packages(&lock("rug", "1.0.0")).expect("a lock"),
                Some("1.1.1"),
            ),
        )
        .expect("written");
        {
            use std::os::unix::fs::PermissionsExt as _;
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes the place it just made to provoke a refusal"
            )]
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500))
                .expect("closed");
        }
        let refused = refresh(&closed, &database, None, &audit).expect_err("closed");
        assert!(
            atomos_error::said(&refused)
                .starts_with(&format!("{} could not be written: ", closed.display())),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-CI-4. Technique: equivalence partitioning over a
    /// checkout -- one that gives both, one that pins a channel or nothing,
    /// one whose member declares no origin, one with no crates directory.
    /// Oracle: specification -- the lock of the releases followed and the
    /// release pinned, or why not, naming the file that says it.
    #[test]
    fn a_checkout_gives_its_adopted_crates_and_its_pinned_release() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let checkout = directory.path();
        let checksum = "a".repeat(64);
        std::fs::create_dir_all(checkout.join("crates/atomos-a")).expect("made");
        std::fs::write(
            checkout.join("crates/atomos-a/Cargo.toml"),
            format!(
                "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
                 [[package.metadata.atomos.origin.upstream]]\nchecksum = \"{checksum}\"\nfollows = \"1.0.1\"\n\
                 licence = \"MIT\"\nname = \"upstream\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n"
            ),
        )
        .expect("written");
        std::fs::write(
            checkout.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\n",
        )
        .expect("written");
        let given = |checkout: &Path| pinned(checkout).map_err(|why| atomos_error::said(&why));
        assert_eq!(
            given(checkout),
            Ok((
                format!(
                    "version = 4\n\n[[package]]\nname = \"upstream\"\nversion = \"1.0.1\"\n\
                     source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                     checksum = \"{checksum}\"\n"
                ),
                "1.100.1".to_owned()
            ))
        );
        std::fs::write(
            checkout.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        )
        .expect("written");
        assert_eq!(
            given(checkout),
            Err(format!(
                "{} pins no release: line 2: the channel \"stable\" is no release of Rust's by its \
                 whole version, such as 1.100.1: a channel moves under the pin (§2), and any other \
                 name is a toolchain a machine links to any directory",
                checkout.join("rust-toolchain.toml").display()
            ))
        );
        std::fs::remove_file(checkout.join("rust-toolchain.toml")).expect("removed");
        assert!(
            given(checkout).is_err_and(|said| said.ends_with(
                "pins no release: it names no release \
                 of Rust's: [toolchain] and channel = \"<release>\" are the lines it must hold, or \
                 rustup runs whichever toolchain the machine takes by default"
            )),
            "a checkout without a pin names none"
        );
        std::fs::write(
            checkout.join("crates/atomos-a/Cargo.toml"),
            "[package]\nname = \"atomos-a\"\n",
        )
        .expect("written");
        assert!(
            given(checkout).is_err_and(|said| said.starts_with(
                "the checkout's adopted code could not be read: the register of adopted code could \
                 not be derived"
            ) && said.contains(
                "the origin crates/atomos-a/Cargo.toml declares could not be read: declares no \
                 [package.metadata.atomos.origin]"
            )),
            "a member that declares no origin derives no register"
        );
        let nowhere = checkout.join("nowhere");
        assert_eq!(
            given(&nowhere),
            Err(format!(
                "the checkout's adopted code could not be read: {} could not be read: No such file or directory (os error 2)",
                nowhere.join("crates").display()
            ))
        );
    }

    /// Verifies: REQ-CI-5. Technique: state transition -- the lock free,
    /// held by another, let go; held past the wait. Oracle: specification
    /// -- one refresh at a time, the second waiting at most its bound.
    #[test]
    fn a_refresh_holds_the_lock_alone_and_waits_at_most_its_bound() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let place = directory.path();
        let held = alone(place, Duration::ZERO).expect("free");
        let busy = alone(place, Duration::from_millis(300)).expect_err("held");
        assert_eq!(
            atomos_error::said(&busy),
            format!(
                "{} was not taken within 0 s: the lock is held by another",
                place.join(".atomos-refresh.lock").display()
            )
        );
        drop(held);
        drop(alone(place, Duration::ZERO).expect("let go"));
        let refused = alone(&place.join("missing"), Duration::ZERO).expect_err("no place");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{} could not be written: ",
                place.join("missing/.atomos-refresh.lock").display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
