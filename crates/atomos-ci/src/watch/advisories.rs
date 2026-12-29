// SPDX-License-Identifier: Apache-2.0

//! The security advisories GitHub publishes for an adopted upstream's
//! repository, judged against the code the crate follows: an advisory is
//! an urgent item unless the version followed is provably outside every
//! range it names as vulnerable -- fail closed: a range missing, a version
//! or a constraint that does not read, a commit followed with no release
//! named beneath it, each keeps the item open (the coordinator's findings
//! of 2026-12-29 on block K1; roadmap M24.47, fish's advisories).
//!
//! What is followed is an interval of versions: a release, the version
//! itself; a commit, every version from the release its manifest names as
//! published nearest below it (`published`) upward, since the commit lies
//! past that release and before an unknown next one. A range is the
//! conjunction GitHub writes, `>= 3.0, < 3.7.2`, each constraint one of
//! `>=`, `>`, `<=`, `<`, `=` and a version of dot-separated numbers; it
//! excludes the interval where every version of the one lies outside the
//! other. Where an advisory names no range but one version that fixes it,
//! a followed interval wholly at or past that version is outside it.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use atomos_conformance::origin::declaration::{Kind, Source};

use super::feeds::{Advisory, Affected, is_commit};
use super::items::{Found, Key, Urgency};
use super::survey::Watched;
use super::upstreams::Upstreams;

/// A version: its dot-separated numbers, compared as numbers, a missing
/// one as zero (`1.2` is `1.2.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version(Vec<u64>);

impl Version {
    /// `text` as a version, a leading `v` allowed; `None` where any part is
    /// not a number (`1.0.0-rc.1`), which nothing here takes as read.
    fn read(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('v').unwrap_or(text);
        if text.is_empty() {
            return None;
        }
        text.split('.')
            .map(|part| part.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()
            .map(Self)
    }

    /// The order of two versions, a missing number as zero.
    fn order(&self, other: &Self) -> Ordering {
        let length = self.0.len().max(other.0.len());
        (0..length)
            .map(|at| {
                let one = self.0.get(at).copied().unwrap_or(0);
                let two = other.0.get(at).copied().unwrap_or(0);
                one.cmp(&two)
            })
            .find(|order| order.is_ne())
            .unwrap_or(Ordering::Equal)
    }
}

/// A bound of an interval: the version and whether it is inside.
type Bound = (Version, bool);

/// An interval of versions, each end open where it is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Interval {
    /// The lowest version, and whether it is inside.
    low: Option<Bound>,
    /// The highest version, and whether it is inside.
    high: Option<Bound>,
}

impl Interval {
    /// The versions `range` names, a conjunction of constraints a comma
    /// joins; `None` where any constraint does not read.
    fn read(range: &str) -> Option<Self> {
        let mut interval = Self::default();
        let mut constraints = 0;
        for constraint in range.split(',').map(str::trim) {
            if constraint.is_empty() {
                return None;
            }
            constraints += 1;
            let (operator, version) = [">=", "<=", "==", ">", "<", "="]
                .iter()
                .find_map(|operator| {
                    constraint
                        .strip_prefix(operator)
                        .map(|rest| (*operator, rest))
                })
                .unwrap_or(("=", constraint));
            let version = Version::read(version)?;
            match operator {
                ">=" => interval.raise((version, true)),
                ">" => interval.raise((version, false)),
                "<=" => interval.lower((version, true)),
                "<" => interval.lower((version, false)),
                _ => {
                    interval.raise((version.clone(), true));
                    interval.lower((version, true));
                }
            }
        }
        (constraints > 0).then_some(interval)
    }

    /// The low end raised to `bound` where it is higher.
    fn raise(&mut self, bound: Bound) {
        let higher = self
            .low
            .as_ref()
            .is_none_or(|(low, inside)| match bound.0.order(low) {
                Ordering::Greater => true,
                Ordering::Equal => *inside && !bound.1,
                Ordering::Less => false,
            });
        if higher {
            self.low = Some(bound);
        }
    }

    /// The high end lowered to `bound` where it is lower.
    fn lower(&mut self, bound: Bound) {
        let lower = self
            .high
            .as_ref()
            .is_none_or(|(high, inside)| match bound.0.order(high) {
                Ordering::Less => true,
                Ordering::Equal => *inside && !bound.1,
                Ordering::Greater => false,
            });
        if lower {
            self.high = Some(bound);
        }
    }

    /// Whether no version lies in both `self` and `other`: one ends below
    /// where the other begins.
    fn apart(&self, other: &Self) -> bool {
        let below = |first: &Self, second: &Self| match (&first.high, &second.low) {
            (Some((high, high_inside)), Some((low, low_inside))) => match high.order(low) {
                Ordering::Less => true,
                Ordering::Equal => !(*high_inside && *low_inside),
                Ordering::Greater => false,
            },
            _ => false,
        };
        below(self, other) || below(other, self)
    }
}

/// The versions `one` follows: the release itself, or from the release
/// published nearest below the commit it follows upward; `None` where it
/// follows a commit and names no such release.
fn followed(one: &Watched) -> Option<Interval> {
    if is_commit(&one.follows) {
        let below = Version::read(one.published.as_deref()?)?;
        return Some(Interval {
            low: Some((below, true)),
            high: None,
        });
    }
    let version = Version::read(&one.follows)?;
    Some(Interval {
        low: Some((version.clone(), true)),
        high: Some((version, true)),
    })
}

/// Whether what `affected` says is vulnerable may hold a version of
/// `followed`: true unless its range reads and lies apart from it, or,
/// with no range, the one version that fixes it reads and `followed` lies
/// wholly at or past it.
fn may_hold(affected: &Affected, followed: &Interval) -> bool {
    match (affected.range.as_deref(), affected.patched.as_deref()) {
        (Some(range), _) => Interval::read(range).is_none_or(|range| !range.apart(followed)),
        (None, Some(patched)) => {
            let Some(fix) = Version::read(patched) else {
                return true;
            };
            let past = followed
                .low
                .as_ref()
                .is_some_and(|(low, _)| low.order(&fix) != Ordering::Less);
            !past
        }
        (None, None) => true,
    }
}

/// Whether `advisory` may concern the code `one` follows: withdrawn, never;
/// otherwise unless the versions followed are known and lie outside every
/// package it names -- one that names none may concern anything.
fn concerns(advisory: &Advisory, one: &Watched) -> bool {
    if advisory.withdrawn {
        return false;
    }
    let Some(followed) = followed(one) else {
        return true;
    };
    advisory.affected.is_empty()
        || advisory
            .affected
            .iter()
            .any(|affected| may_hold(affected, &followed))
}

/// The items of the advisories GitHub published for `one`'s upstream,
/// `listed`: each that may concern the code followed ([`concerns`]),
/// urgent from the day it was published -- whoever takes it judges it
/// against the code followed and takes its fix over, or says why none is
/// needed.
pub(crate) fn advised(one: &Watched, listed: &[Advisory]) -> Vec<Found> {
    listed
        .iter()
        .filter(|advisory| concerns(advisory, one))
        .map(|advisory| {
            let graded = advisory
                .severity
                .as_deref()
                .map_or_else(String::new, |severity| format!(", {severity}"));
            Found {
                key: Key::new(&one.directory, &one.name, &advisory.id),
                urgency: Urgency::Urgent,
                due: advisory.published,
                what: format!(
                    "GitHub's advisory {} of {} ({}{graded}): {}; judge it against {} followed \
                     and take its fix over",
                    advisory.id, one.name, advisory.published, advisory.summary, one.follows
                ),
            }
        })
        .collect()
}

/// What the advisories of the adopted upstreams on GitHub gave a run.
#[derive(Debug, Default)]
pub(crate) struct Advised {
    /// Their items.
    pub(crate) found: Vec<Found>,
    /// The crates, by directory, and the upstream, whose advisories were
    /// read whole this run: only an item of theirs no longer found is
    /// reached.
    pub(crate) read_crates: BTreeSet<(String, String)>,
    /// The crates, by directory, and the upstream, whose advisories could
    /// not be read: their items stay as they were.
    pub(crate) unread_crates: BTreeSet<(String, String)>,
    /// The sources read.
    pub(crate) read: BTreeSet<String>,
    /// The sources not read, each with why.
    pub(crate) unread: BTreeMap<String, String>,
}

/// The advisories GitHub publishes for each upstream of `watched` adopted
/// from a repository there -- followed at a release or at a commit --
/// read through `upstreams` and judged ([`advised`]).
pub(crate) fn advisories(watched: &[Watched], upstreams: &dyn Upstreams) -> Advised {
    let mut advised_here = Advised::default();
    for one in watched {
        let Source::Git(url) = &one.source else {
            continue;
        };
        if one.kind != Kind::Adopted {
            continue;
        }
        let source = format!("advisories {url}");
        let of = (one.directory.clone(), one.name.clone());
        match upstreams.advisories(url) {
            Ok(None) => {}
            Ok(Some(listed)) => {
                advised_here.found.extend(advised(one, &listed));
                advised_here.read_crates.insert(of);
                advised_here.read.insert(source);
            }
            Err(unread) => {
                advised_here.unread_crates.insert(of);
                advised_here
                    .unread
                    .insert(source, atomos_error::said(&unread));
            }
        }
    }
    advised_here
}

/// Whether the advisory item `key` is reached, asked of one no longer
/// found: only where its crate's advisories were read whole this run,
/// `read_crates` -- the advisory withdrawn, or no longer concerning the
/// code followed -- or where no crate follows its upstream any more,
/// `watched` holding none of that directory and upstream.
pub(crate) fn reached(
    key: &Key,
    read_crates: &BTreeSet<(String, String)>,
    watched: &[Watched],
) -> bool {
    read_crates.contains(&(key.directory.clone(), key.upstream.clone()))
        || !watched
            .iter()
            .any(|one| one.directory == key.directory && one.name == key.upstream)
}

#[cfg(test)]
mod tests {
    //! The judgement of an advisory against the code followed, by
    //! partition of what GitHub can say and of what a crate can follow;
    //! the oracle is the rule above: only a version provably outside every
    //! vulnerable range drops an advisory.

    use std::collections::{BTreeMap, BTreeSet};

    use atomos_conformance::origin::Mapped;
    use atomos_conformance::origin::declaration::{Kind, Source};
    use jiff::civil::date;

    use super::{Interval, Version, advised, reached};
    use crate::watch::feeds::{Advisory, Affected};
    use crate::watch::items::Key;
    use crate::watch::survey::Watched;

    const FISH: &str = "https://github.com/fish-shell/fish-shell";

    /// A crate following fish at `follows`, its release below `published`.
    fn fish(follows: &str, published: Option<&str>) -> Watched {
        Watched {
            directory: "crates/atomos-aosh".to_owned(),
            kind: Kind::Adopted,
            name: "fish-shell".to_owned(),
            source: Source::Git(FISH.to_owned()),
            follows: follows.to_owned(),
            checksum: None,
            kept: BTreeMap::new(),
            units: Vec::new(),
            generators: Vec::new(),
            mapped: Mapped::default(),
            published: published.map(str::to_owned),
        }
    }

    /// An advisory published on 2026-12-01, `range` and `patched` its one
    /// package's.
    fn advisory(id: &str, range: Option<&str>, patched: Option<&str>) -> Advisory {
        Advisory {
            id: id.to_owned(),
            published: date(2026, 12, 1),
            severity: Some("high".to_owned()),
            summary: "a completion runs a command".to_owned(),
            withdrawn: false,
            affected: vec![Affected {
                range: range.map(str::to_owned),
                patched: patched.map(str::to_owned),
            }],
        }
    }

    fn ids(one: &Watched, listed: &[Advisory]) -> Vec<String> {
        advised(one, listed)
            .into_iter()
            .map(|found| found.key.release)
            .collect()
    }

    /// Verifies: the Shell's block K1 (fish's advisories in the upstream
    /// watch, roadmap M24.47; the coordinator's finding 1 of 2026-12-29).
    /// Technique: partition of the range against a release followed --
    /// below it, above it, holding it, at its open and closed ends -- and
    /// boundary at 4.10.0 itself. Oracle: the rule: an advisory published
    /// before the release followed whose range holds that release is kept,
    /// whatever its day; one whose range lies apart is dropped.
    #[test]
    fn an_advisory_is_kept_while_its_range_may_hold_the_release_followed() {
        let one = fish("4.10.0", None);
        let listed = [
            advisory(
                "GHSA-aaaa-aaaa-aaaa",
                Some(">= 4.0.0, < 4.10.1"),
                Some("4.10.1"),
            ),
            advisory("GHSA-bbbb-bbbb-bbbb", Some("< 4.10.0"), Some("4.10.0")),
            advisory("GHSA-cccc-cccc-cccc", Some("<= 4.10.0"), None),
            advisory("GHSA-dddd-dddd-dddd", Some("> 4.10.0"), None),
            advisory(
                "GHSA-eeee-eeee-eeee",
                Some(">= 3.0, < 3.7.2"),
                Some("3.7.2"),
            ),
            advisory("GHSA-ffff-ffff-ffff", Some("= 4.10"), None),
        ];
        assert_eq!(
            ids(&one, &listed),
            [
                "GHSA-aaaa-aaaa-aaaa",
                "GHSA-cccc-cccc-cccc",
                "GHSA-ffff-ffff-ffff"
            ]
        );
    }

    /// Verifies: as above. Technique: error guessing -- what GitHub may
    /// write that does not read: no range and no fix, a range of another
    /// grammar, a pre-release version, several fixes, no package at all;
    /// and a fix with no range. Oracle: the rule fails closed: only a fix
    /// read with no range, the release past it, drops the advisory.
    #[test]
    fn an_advisory_that_does_not_read_is_kept() {
        let one = fish("4.10.0", None);
        let mut nameless = advisory("GHSA-gggg-gggg-gggg", None, None);
        nameless.affected.clear();
        let listed = [
            advisory("GHSA-aaaa-aaaa-aaaa", None, None),
            advisory("GHSA-bbbb-bbbb-bbbb", Some("~> 4.0"), None),
            advisory("GHSA-cccc-cccc-cccc", Some("< 4.10.0-rc.1"), None),
            advisory("GHSA-dddd-dddd-dddd", None, Some("4.9.0, 4.10.1")),
            advisory("GHSA-eeee-eeee-eeee", None, Some("4.9.0")),
            advisory("GHSA-ffff-ffff-ffff", None, Some("4.11.0")),
            nameless,
        ];
        assert_eq!(
            ids(&one, &listed),
            [
                "GHSA-aaaa-aaaa-aaaa",
                "GHSA-bbbb-bbbb-bbbb",
                "GHSA-cccc-cccc-cccc",
                "GHSA-dddd-dddd-dddd",
                "GHSA-ffff-ffff-ffff",
                "GHSA-gggg-gggg-gggg"
            ]
        );
    }

    /// Verifies: as above (the coordinator's finding 2 of 2026-12-29).
    /// Technique: partition of what a commit followed is judged by: the
    /// release named below it, and none. Oracle: the commit lies at or past
    /// the release below it: an advisory fixed before that release is
    /// dropped, one whose range reaches past it kept; with no release named
    /// every advisory is kept.
    #[test]
    fn a_commit_followed_is_judged_from_the_release_below_it_upward() {
        let commit = "a".repeat(40);
        let listed = [
            advisory("GHSA-aaaa-aaaa-aaaa", Some("< 0.6.0"), Some("0.6.0")),
            advisory("GHSA-bbbb-bbbb-bbbb", Some("< 0.8.0"), Some("0.8.0")),
            advisory("GHSA-cccc-cccc-cccc", Some(">= 0.9.0"), None),
        ];
        assert_eq!(
            ids(&fish(&commit, Some("0.7.0")), &listed),
            ["GHSA-bbbb-bbbb-bbbb", "GHSA-cccc-cccc-cccc"]
        );
        assert_eq!(ids(&fish(&commit, None), &listed).len(), 3);
        let mut gone = advisory("GHSA-dddd-dddd-dddd", None, None);
        gone.withdrawn = true;
        assert_eq!(ids(&fish(&commit, None), &[gone]), Vec::<String>::new());
    }

    /// Verifies: as above (the coordinator's finding 2 of 2026-12-29).
    /// Technique: partition -- the crate's advisories read this run, not
    /// read, and the crate gone from the checkout. Oracle: an advisory item
    /// no longer found is reached only where its advisories were read whole
    /// this run, or where no crate follows its upstream any more.
    #[test]
    fn an_advisory_item_is_reached_only_where_its_advisories_were_read() {
        let key = Key::new("crates/atomos-aosh", "fish-shell", "GHSA-aaaa-aaaa-aaaa");
        let watched = [fish(&"a".repeat(40), Some("4.10.0"))];
        let read: BTreeSet<(String, String)> =
            [("crates/atomos-aosh".to_owned(), "fish-shell".to_owned())].into();
        assert!(reached(&key, &read, &watched));
        assert!(!reached(&key, &BTreeSet::new(), &watched));
        assert!(reached(&key, &BTreeSet::new(), &[]));
    }

    /// Verifies: as above. Technique: boundary -- versions of other lengths
    /// and a leading `v`; constraints that narrow each other. Oracle:
    /// numbers compared as numbers, a missing one as zero.
    #[test]
    fn versions_and_ranges_read_as_numbers() {
        let ten = Version::read("4.10").expect("a version");
        let nine = Version::read("v4.9.0").expect("a version");
        assert!(nine.order(&ten).is_lt());
        assert!(
            ten.order(&Version::read("4.10.0").expect("a version"))
                .is_eq()
        );
        assert_eq!(Version::read("4.10.0-rc.1"), None);
        let narrowed = Interval::read(">= 1.0, > 1.0, < 3.0, <= 2.0").expect("a range");
        let exactly = |text: &str| Interval::read(&format!("= {text}")).expect("a range");
        assert!(narrowed.apart(&exactly("1.0")));
        assert!(!narrowed.apart(&exactly("2.0")));
        assert!(narrowed.apart(&exactly("2.0.1")));
        assert_eq!(Interval::read(""), None);
        assert_eq!(Interval::read(">= 1.0,"), None);
    }
}
