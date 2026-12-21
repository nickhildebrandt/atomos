// SPDX-License-Identifier: Apache-2.0

//! What a package step's result is kept under beyond its key: exactly what
//! it installs ([decision 0208], R-106 Q1, narrowing Q-079).
//!
//! A step from the first one that installs packages on depends on the
//! archive as well as on its configuration: an update to a package it
//! installs has to reach the image (Q-079). Until 2026-12-20 the whole
//! archive's state stood for that -- a digest of every index line of the
//! three suites -- so a security update to any package of trixie-security,
//! installed by the project or not, ran every package step again: the office
//! example's 70 seconds every night (research performance-2026-12, §7.4).
//!
//! What a step installs says the same intent exactly. The resolver chooses
//! every step's packages before the first runs -- atomos's own, needing the
//! verified indexes and what the steps before install, never dpkg
//! (`supply::planned`) -- so each step's result is kept under a
//! chain: the moment the programs stamp (`SOURCE_DATE_EPOCH`, Q-277), then,
//! step after step, every package the step installs by name, version,
//! architecture and SHA-256. An update to anything a step installs changes
//! its link and every one after it, and those steps run again; an update to
//! anything else changes nothing.
//!
//! **Held, not assumed.** A step that ran is held to what it was kept for:
//! every package handed to its programs is one it was chosen to install
//! ([`Installed::own`]), or its result -- and every one after it -- is not
//! kept (`crate::store::Error::Unplanned`). One chosen and not handed only
//! keys it finer than it needs. A step that builds from
//! source keys the environment it built in as well, by the packages the
//! facility chose for it ([`crate::run`]).
//!
//! [decision 0208]: ../../../docs/decisions/0208-package-steps-keyed-by-what-they-install.md

use std::collections::{BTreeMap, BTreeSet};

use atomos_cryptography::digest::Sha256;

use crate::index::Catalogue;
use crate::keys::Key;
use crate::plan::Plan;

/// What each step from the first one that installs packages on is kept
/// under beyond its key, by its key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Installed {
    steps: BTreeMap<Key, Link>,
}

/// One step's link of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    /// The chain up to it, its own packages included.
    digest: [u8; 32],
    /// The SHA-256 of each package it installs itself.
    own: BTreeSet<String>,
}

impl Installed {
    /// The chain of `plan`'s steps: every package each installs, as the
    /// resolver chooses them from `universe` and `catalogue` names them,
    /// after the moment `epoch` the programs stamp.
    #[must_use]
    pub fn of(
        plan: &Plan,
        (catalogue, universe): (&Catalogue, &crate::resolve::Universe<'_>),
        epoch: Option<u64>,
    ) -> Self {
        let mut lines: BTreeMap<usize, BTreeSet<(String, String)>> = BTreeMap::new();
        for (chosen, index) in crate::supply::planned(plan, (catalogue, universe)) {
            let sha256 = catalogue
                .entry(&chosen.name, &chosen.version, &chosen.architecture)
                .map_or_else(String::new, |entry| entry.sha256.clone());
            let line = format!(
                "{} {} {} {sha256}",
                chosen.name, chosen.version, chosen.architecture
            );
            lines.entry(index).or_default().insert((line, sha256));
        }
        let mut digest = begun(epoch);
        let mut past_packages = false;
        let mut steps = BTreeMap::new();
        for (index, planned) in plan.steps.iter().enumerate() {
            past_packages |= planned.installs;
            let own = lines.remove(&index).unwrap_or_default();
            if planned.installs {
                digest = linked(&digest, own.iter().map(|(line, _)| line.as_str()));
            }
            if past_packages {
                steps.insert(
                    planned.key,
                    Link {
                        digest,
                        own: own.into_iter().map(|(_, sha256)| sha256).collect(),
                    },
                );
            }
        }
        Self { steps }
    }

    /// What the step keyed `key` is kept under beyond its key, where it is
    /// one of the chain's.
    #[must_use]
    pub fn digest(&self, key: &Key) -> Option<[u8; 32]> {
        self.steps.get(key).map(|link| link.digest)
    }

    /// The SHA-256 of each package the step keyed `key` was chosen to
    /// install, where it is one of the chain's.
    #[must_use]
    pub fn own(&self, key: &Key) -> Option<&BTreeSet<String>> {
        self.steps.get(key).map(|link| &link.own)
    }
}

/// The chain's start: the moment the programs stamp, or that there is none.
fn begun(epoch: Option<u64>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"atomos packages installed, from the moment");
    match epoch {
        Some(epoch) => {
            hasher.update(&[1]);
            hasher.update(&epoch.to_le_bytes());
        }
        None => hasher.update(&[0]),
    }
    hasher.finish()
}

/// The chain `before`, and a step's `lines` after it, each with its length.
fn linked<'a>(before: &[u8; 32], lines: impl Iterator<Item = &'a str>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"atomos packages installed, a step");
    hasher.update(before);
    for line in lines {
        hasher.update(&(line.len() as u64).to_le_bytes());
        hasher.update(line.as_bytes());
    }
    hasher.finish()
}

/// What a step that builds from source keeps its result under beyond what
/// [`Installed`] gives it: every package of each environment it built in,
/// as the facility chose them, in the order it asked ([`crate::facility`]).
#[must_use]
pub fn environments<'a>(lines: impl Iterator<Item = &'a [String]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"atomos environments built in");
    for environment in lines {
        hasher.update(&(environment.len() as u64).to_le_bytes());
        for line in environment {
            hasher.update(&(line.len() as u64).to_le_bytes());
            hasher.update(line.as_bytes());
        }
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_ne, proptest};

    use super::{Installed, begun, environments, linked};
    use crate::keys::Key;

    #[test]
    fn the_chain_begins_with_the_moment_and_tells_none_from_nought() {
        assert_eq!(begun(Some(1)), begun(Some(1)));
        assert_ne!(begun(Some(1)), begun(Some(2)));
        assert_ne!(begun(None), begun(Some(0)));
    }

    #[test]
    fn a_step_s_link_depends_on_the_chain_before_and_on_every_line() {
        let start = begun(Some(1_757_669_741));
        let libc6 = "libc6 2.41-12 amd64 aa";
        let linked_once = linked(&start, [libc6].into_iter());
        assert_eq!(linked_once, linked(&start, [libc6].into_iter()));
        assert_ne!(linked_once, linked(&begun(None), [libc6].into_iter()));
        assert_ne!(
            linked_once,
            linked(&start, ["libc6 2.41-12+deb13u1 amd64 bb"].into_iter())
        );
        assert_ne!(linked_once, linked(&start, std::iter::empty()));
        // Lines are framed: two lines are never one line of both.
        assert_ne!(
            linked(&start, ["ab", "c"].into_iter()),
            linked(&start, ["a", "bc"].into_iter())
        );
    }

    #[test]
    fn environments_are_framed_by_environment_and_by_line() {
        let one = |lines: &[&[&str]]| {
            let owned: Vec<Vec<String>> = lines
                .iter()
                .map(|environment| environment.iter().map(|line| (*line).to_owned()).collect())
                .collect();
            environments(owned.iter().map(Vec::as_slice))
        };
        assert_eq!(one(&[&["gcc 14 amd64 aa"]]), one(&[&["gcc 14 amd64 aa"]]));
        assert_ne!(one(&[&["a", "b"]]), one(&[&["a"], &["b"]]));
        assert_ne!(one(&[&["ab"]]), one(&[&["a", "b"]]));
        assert_ne!(one(&[]), one(&[&[]]));
    }

    #[test]
    fn a_step_outside_the_chain_has_no_link_and_no_packages() {
        let none = Installed::default();
        assert_eq!(none.digest(&Key::root()), None);
        assert_eq!(none.own(&Key::root()), None);
    }

    proptest! {
        #[test]
        fn any_two_different_lists_of_lines_link_differently(
            first in proptest::collection::vec("[a-z0-9 .+:~-]{0,12}", 0..5),
            second in proptest::collection::vec("[a-z0-9 .+:~-]{0,12}", 0..5),
            epoch in any::<u64>(),
        ) {
            proptest::prop_assume!(first != second);
            let start = begun(Some(epoch));
            prop_assert_ne!(
                linked(&start, first.iter().map(String::as_str)),
                linked(&start, second.iter().map(String::as_str))
            );
        }
    }
}
