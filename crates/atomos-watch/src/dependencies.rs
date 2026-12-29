// SPDX-License-Identifier: Apache-2.0

//! The crates both locks pin -- the workspace's `Cargo.lock` and the fuzz
//! targets' `fuzz/Cargo.lock` -- held to the intake's rule as everything
//! atomos builds is (D-20261223-0713: the newest stable version): a newer
//! release of a crate past the rule's grace is a work item that says how
//! long it has been out. One still in its week is said by nothing: the
//! rule holds it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_intake::version::Version;
use jiff::civil::Date;

use super::feeds::Entry;
use super::items::{Found, Key, Urgency};
use super::lag::Lag;
use super::survey::release_of;

/// The registry a lock names crates.io by.
pub const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The locks read, by their paths from the root.
pub const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];

/// The crates.io crates the locks pin: each crate's name, and each version
/// pinned with the locks that pin it.
pub type Pinned = BTreeMap<String, BTreeMap<String, BTreeSet<&'static str>>>;

/// The crates.io crates `locks` pin, each a lock's path and its text.
///
/// # Errors
///
/// [`atomos_cargo::lock::Malformed`]: a lock that cannot be read.
pub fn pinned(
    locks: &[(&'static str, String)],
) -> Result<Pinned, (&'static str, atomos_cargo::lock::Malformed)> {
    let mut pinned = Pinned::new();
    for (path, text) in locks {
        let lock = atomos_cargo::lock::read(text).map_err(|error| (*path, error))?;
        for package in lock
            .packages
            .into_iter()
            .filter(|package| package.source.as_deref() == Some(CRATES_IO))
        {
            pinned
                .entry(package.name)
                .or_default()
                .entry(package.version)
                .or_default()
                .insert(*path);
        }
    }
    Ok(pinned)
}

/// The newest release of `entries` after `pinned`, as the rule takes one:
/// neither yanked nor of a development series.
fn newest<'a>(entries: &'a [Entry], pinned: &Version) -> Option<(Version, &'a Entry)> {
    entries
        .iter()
        .filter(|entry| !entry.yanked)
        .filter_map(|entry| Some((release_of(&entry.version)?, entry)))
        .filter(|(version, _)| version > pinned && !version.is_development(false))
        .max_by(|one, other| one.0.cmp(&other.0))
}

/// Why crates.io's index cannot be read for a crate the locks pin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// It names no day its newest release was published: no age to hold
    /// to the rule.
    #[error("crates.io's index names no day {name} {version} was published")]
    Undated {
        /// The crate.
        name: String,
        /// Its newest release.
        version: String,
    },
}

/// A newer release past the rule's grace, and what pins a version before
/// it.
struct Behind {
    published: Date,
    due: Date,
    pinned: Vec<String>,
    locks: BTreeSet<&'static str>,
}

/// What a newer release of crate `name`, of which `versions` are pinned,
/// asks, as crates.io's index lists `entries`, on `today`: an item for each
/// newest release past the rule's grace, naming every version pinned before
/// it -- one item, however many versions the locks pin.
///
/// # Errors
///
/// [`Unread::Undated`]: the index names no day its newest release was
/// published.
pub fn behind(
    name: &str,
    versions: &BTreeMap<String, BTreeSet<&'static str>>,
    entries: &[Entry],
    today: Date,
) -> Result<Vec<Found>, Unread> {
    let mut releases: BTreeMap<String, Behind> = BTreeMap::new();
    for (pinned, locks) in versions {
        let Some(pinned_version) = release_of(pinned) else {
            continue;
        };
        let Some((version, entry)) = newest(entries, &pinned_version) else {
            continue;
        };
        let Some(published) = entry.published else {
            return Err(Unread::Undated {
                name: name.to_owned(),
                version: entry.version.clone(),
            });
        };
        // Held in its week, or passed over by the rule: nothing to say.
        let Some(due) = super::survey::due_of(
            atomos_intake::rule::Cadence::Series,
            &pinned_version,
            &version,
            published,
            false,
            today,
        )
        .filter(|due| *due <= today) else {
            continue;
        };
        let release = releases.entry(entry.version.clone()).or_insert(Behind {
            published,
            due,
            pinned: Vec::new(),
            locks: BTreeSet::new(),
        });
        release.due = release.due.min(due);
        release.pinned.push(pinned.clone());
        release.locks.extend(locks.iter().copied());
    }
    Ok(releases
        .into_iter()
        .map(|(release, behind)| {
            let days = (today - behind.published).get_days();
            let locks: Vec<&str> = behind.locks.iter().copied().collect();
            Found::version(
                Key::new(&locks.join(" and "), name, &release),
                Urgency::Routine,
                behind.due,
                format!(
                    "{name} {} {} pinned; {release} came out on {}, {days} day(s) ago, past the \
                     intake's week: take it (cargo update, or the requirement of the manifests \
                     that name {name} where it is of a newer series)",
                    behind.pinned.join(" and "),
                    if behind.pinned.len() == 1 {
                        "is"
                    } else {
                        "are"
                    },
                    behind.published,
                ),
            )
        })
        .collect())
}

/// How far each version of crate `name` that `versions` holds pinned is
/// behind the releases crates.io's index lists in `entries`, read on
/// `today`: a part for each version, placed in the locks that pin it.
#[must_use]
pub fn lags(
    name: &str,
    versions: &BTreeMap<String, BTreeSet<&'static str>>,
    entries: &[Entry],
    today: Date,
) -> Vec<Lag> {
    let releases: Vec<super::lag::Release<'_>> = entries
        .iter()
        .filter(|entry| !entry.yanked)
        .filter_map(|entry| {
            Some((
                release_of(&entry.version)?,
                entry.version.as_str(),
                entry.published,
            ))
        })
        .filter(|(version, _, _)| !version.is_development(false))
        .collect();
    versions
        .iter()
        .filter_map(|(version, locks)| {
            let locks: Vec<&str> = locks.iter().copied().collect();
            super::lag::measured(
                (&locks.join(" and "), name),
                version,
                releases.iter().cloned(),
                today,
            )
        })
        .collect()
}

/// The release an item of a crate the index lists no more is of: none a
/// version reads as, so that only the locks no longer pinning the crate
/// reach it.
pub const UNLISTED: &str = "unlisted";

/// What a crate `name` asks, of which `versions` are pinned, that
/// crates.io's index lists no more -- taken down, as a crate found
/// malicious is: an urgent item due `today`, to read why and take it out.
#[must_use]
pub fn unlisted(
    name: &str,
    versions: &BTreeMap<String, BTreeSet<&'static str>>,
    today: Date,
) -> Found {
    let locks: BTreeSet<&str> = versions.values().flatten().copied().collect();
    let locks: Vec<&str> = locks.into_iter().collect();
    let pinned: Vec<&str> = versions.keys().map(String::as_str).collect();
    Found::version(
        Key::new(&locks.join(" and "), name, UNLISTED),
        Urgency::Urgent,
        today,
        format!(
            "{name} {} {} pinned, and crates.io's index lists no crate {name}: read why it was \
             taken down, and take it out of every lock (the requirement of the manifests that \
             name it)",
            pinned.join(" and "),
            if pinned.len() == 1 { "is" } else { "are" }
        ),
    )
}

/// Whether the locks pin every version of `name` at `release` or a newer
/// one now, or no longer pin it at all: an item of it reached.
#[must_use]
pub fn reached(pinned: &Pinned, name: &str, release: &str) -> bool {
    let Some(versions) = pinned.get(name) else {
        return true;
    };
    let Some(release) = release_of(release) else {
        return false;
    };
    versions
        .keys()
        .filter_map(|version| release_of(version))
        .all(|version| version >= release)
}

#[cfg(test)]
mod tests {
    //! The locks' crates held to the intake's rule: the oracle is its week
    //! (REQ-DEP-17), counted from the day crates.io says.

    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use jiff::civil::{Date, date};

    use super::{CRATES_IO, Entry, UNLISTED, behind, pinned, reached, unlisted};
    use crate::items::Urgency;

    const TODAY: Date = date(2026, 12, 26);

    fn entry(version: &str, published: Option<Date>, yanked: bool) -> Entry {
        Entry {
            version: version.to_owned(),
            checksum: "a".to_owned(),
            yanked,
            published,
        }
    }

    fn lock(packages: &[(&str, &str, bool)]) -> String {
        let mut text = "version = 4\n".to_owned();
        for (name, version, registry) in packages {
            let _ = writeln!(
                text,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\""
            );
            if *registry {
                let _ = writeln!(
                    text,
                    "source = \"{CRATES_IO}\"\nchecksum = \"{}\"",
                    "0".repeat(64)
                );
            }
        }
        text
    }

    /// Verifies: REQ-DEP-273.
    /// Technique: partition -- a crate of crates.io in both locks, one in
    /// one, a member of the workspace (no source), a lock that is no lock.
    #[test]
    fn both_locks_crates_io_crates_are_read_with_the_locks_that_pin_them() {
        let read = pinned(&[
            (
                "Cargo.lock",
                lock(&[("quick-xml", "0.41.0", true), ("atomos-ci", "0.1.0", false)]),
            ),
            (
                "fuzz/Cargo.lock",
                lock(&[("quick-xml", "0.41.0", true), ("syn", "2.0.1", true)]),
            ),
        ])
        .expect("read");
        let both: BTreeSet<&str> = ["Cargo.lock", "fuzz/Cargo.lock"].into();
        assert_eq!(read["quick-xml"]["0.41.0"], both);
        assert_eq!(read["syn"]["2.0.1"], ["fuzz/Cargo.lock"].into());
        assert!(!read.contains_key("atomos-ci"));
        assert_eq!(
            pinned(&[("Cargo.lock", "[[package]".to_owned())]).map_err(|(path, _)| path),
            Err("Cargo.lock")
        );
    }

    /// Verifies: REQ-DEP-273.
    /// Technique: boundary -- the newest release out 6 days (held, said by
    /// nothing), 7 days (due, said with its age); partition -- a yanked or
    /// development release passed over, a release without a day unread, none
    /// newer, a pinned version that reads as none.
    #[test]
    fn a_newer_release_past_the_intake_s_week_is_said_with_its_age() {
        let versions: BTreeMap<String, BTreeSet<&str>> = [(
            "0.41.0".to_owned(),
            ["Cargo.lock", "fuzz/Cargo.lock"].into(),
        )]
        .into();
        let out = |days: i64| {
            Some(
                TODAY
                    .checked_sub(jiff::Span::new().days(days))
                    .expect("a day"),
            )
        };
        assert_eq!(
            behind(
                "quick-xml",
                &versions,
                &[entry("0.43.0", out(6), false)],
                TODAY
            ),
            Ok(Vec::new())
        );
        let found = behind(
            "quick-xml",
            &versions,
            &[
                entry("0.43.0", out(7), false),
                entry("0.44.0", out(30), true),
                entry("0.45.0-rc.1", out(30), false),
                entry("0.40.0", out(300), false),
            ],
            TODAY,
        )
        .expect("read");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key.directory, "Cargo.lock and fuzz/Cargo.lock");
        assert_eq!(found[0].key.release, "0.43.0");
        assert_eq!(found[0].due, TODAY);
        assert!(
            found[0].what.starts_with(
                "quick-xml 0.41.0 is pinned; 0.43.0 came out on 2026-12-19, 7 day(s) ago"
            ),
            "{}",
            found[0].what
        );
        assert_eq!(
            behind(
                "quick-xml",
                &versions,
                &[entry("0.43.0", None, false)],
                TODAY
            ),
            Err(super::Unread::Undated {
                name: "quick-xml".to_owned(),
                version: "0.43.0".to_owned()
            })
        );
        assert_eq!(
            behind(
                "quick-xml",
                &versions,
                &[entry("0.41.0", out(9), false)],
                TODAY
            ),
            Ok(Vec::new())
        );
        let odd: BTreeMap<String, BTreeSet<&str>> =
            [("x".to_owned(), ["Cargo.lock"].into())].into();
        assert_eq!(
            behind("odd", &odd, &[entry("1.0.0", out(9), false)], TODAY),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: partition -- an item reached by a newer pin, not reached,
    /// its crate gone from the locks, a release that reads as none; a crate
    /// the index lists no more, urgent and due at once until it leaves them.
    #[test]
    fn an_item_of_a_dependency_is_reached_when_the_locks_pin_its_release() {
        let read = pinned(&[(
            "Cargo.lock",
            lock(&[("quick-xml", "0.43.0", true), ("syn", "2.0.1", true)]),
        )])
        .expect("read");
        assert!(reached(&read, "quick-xml", "0.43.0"));
        assert!(!reached(&read, "syn", "2.0.9"));
        assert!(reached(&read, "gone", "1.0.0"));
        // A crate the index lists no more is reached only by leaving the
        // locks.
        assert!(!reached(&read, "syn", UNLISTED));
        assert!(reached(&read, "gone", UNLISTED));
        let taken = unlisted("syn", &read["syn"], TODAY);
        assert_eq!(
            (taken.urgency, taken.due, taken.key.directory.as_str()),
            (Urgency::Urgent, TODAY, "Cargo.lock")
        );
        assert!(
            taken
                .what
                .starts_with("syn 2.0.1 is pinned, and crates.io's index lists no crate syn")
        );
        assert!(!reached(&read, "syn", "x"));
        // Of two versions pinned, the one still before the release keeps
        // the item open.
        let two = pinned(&[
            ("Cargo.lock", lock(&[("windows-sys", "0.61.2", true)])),
            ("fuzz/Cargo.lock", lock(&[("windows-sys", "0.48.0", true)])),
        ])
        .expect("read");
        assert!(!reached(&two, "windows-sys", "0.61.0"));
        assert!(reached(&two, "windows-sys", "0.48.0"));
    }

    /// Verifies: REQ-DEP-273.
    /// Technique: partition -- two versions pinned behind one newest
    /// release (the smoke run's windows-sys, two lines of one key that the
    /// next run could not read): one item naming both, the earlier due.
    #[test]
    fn versions_pinned_behind_one_release_are_one_item() {
        let versions: BTreeMap<String, BTreeSet<&str>> = [
            (
                "0.48.0".to_owned(),
                ["Cargo.lock", "fuzz/Cargo.lock"].into(),
            ),
            ("0.61.2".to_owned(), ["Cargo.lock"].into()),
        ]
        .into();
        let published = date(2026, 11, 30);
        let found = behind(
            "windows-sys",
            &versions,
            &[
                entry("0.100.0", Some(published), false),
                entry("0.101.0", Some(published), false),
            ],
            TODAY,
        )
        .expect("read");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key.directory, "Cargo.lock and fuzz/Cargo.lock");
        assert_eq!(found[0].key.release, "0.101.0");
        assert!(
            found[0].what.starts_with(
                "windows-sys 0.48.0 and 0.61.2 are pinned; 0.101.0 came out on 2026-11-30, 26 \
                 day(s) ago"
            ),
            "{}",
            found[0].what
        );
    }
}
