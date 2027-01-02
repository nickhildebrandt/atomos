// SPDX-License-Identifier: Apache-2.0

//! A pool's `compatibility` (zpoolprops(7), zpool-features(7)): the feature
//! set a pool may have enabled, named by a file OpenZFS reads from
//! `/usr/share/zfs/compatibility.d`, where every series of OpenZFS ships
//! one of its own, `openzfs-<major>.<minor>`, listing the features that
//! series knows. A pool's epoch is such a series: the one every image
//! that may start the machine knows (decision 0054's version paragraph,
//! roadmap M19.24), so that the image before a change of series imports
//! every pool the image after it made or kept.
//!
//! **The two-slot rule** ([`of_slots`]): a machine starts from either of
//! its two slots, so a pool's feature set is the older series' of the two
//! -- a feature is enabled only once both slots' OpenZFS knows it. The
//! one function that answers it, for every act that sets the property:
//! the pool's creation ([`created`]), and its raising after an update is
//! blessed (roadmap M16.16), with the series of both slots.
//!
//! OpenZFS's own files are the files per epoch: each lists the features
//! of its series, and ships with every later release
//! (`cmd/zpool/compatibility.d/` of OpenZFS 2.4.5), so an image that
//! carries a newer series still names the older one its fallback knows.

use std::cmp::Ordering;

/// The name of the pool's property.
pub const PROPERTY: &str = "compatibility";

/// The feature set of the series the image carries, OpenZFS's own file
/// of that name ([`FeatureSet::CARRIED`]'s): the series of
/// [`crate::pin::VERSION`], held to it by a test.
pub const CARRIED: &str = "openzfs-2.4";

/// The prefix of the name of OpenZFS's file for one of its series.
const PREFIX: &str = "openzfs-";

/// A series of OpenZFS, and the feature set its file names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureSet {
    /// The major number of the series: 2 of 2.4.
    pub major: u16,
    /// The minor number of the series: 4 of 2.4.
    pub minor: u16,
}

impl FeatureSet {
    /// The series the image carries, whose file is [`CARRIED`].
    pub const CARRIED: Self = Self { major: 2, minor: 4 };

    /// The series a file of OpenZFS's is named for, `openzfs-2.4`: none
    /// for another name -- an operating system's variant
    /// (`openzfs-2.4-linux`), `legacy`, `off`, a list of several -- which
    /// atomos never sets.
    #[must_use]
    pub fn read(name: &str) -> Option<Self> {
        let (major, minor) = name.strip_prefix(PREFIX)?.split_once('.')?;
        Some(Self {
            major: number(major)?,
            minor: number(minor)?,
        })
    }

    /// The series of the release `release`, as a release names itself
    /// (`2.4.5`, [`crate::pin::VERSION`]).
    #[must_use]
    pub fn of_release(release: &str) -> Option<Self> {
        let mut parts = release.split('.');
        let (major, minor, patch) = (parts.next()?, parts.next()?, parts.next()?);
        number(patch)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major: number(major)?,
            minor: number(minor)?,
        })
    }

    /// The name of OpenZFS's file that lists the series' features: what the
    /// pool's property is set to.
    #[must_use]
    pub fn name(self) -> String {
        format!("{PREFIX}{}.{}", self.major, self.minor)
    }
}

impl Ord for FeatureSet {
    /// Older first: by the major number, then by the minor.
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor).cmp(&(other.major, other.minor))
    }
}

impl PartialOrd for FeatureSet {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A number of a series as OpenZFS writes it: decimal digits, no sign, no
/// leading zero but nought itself.
fn number(text: &str) -> Option<u16> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let canonical = text == "0" || !text.starts_with('0');
    (digits && canonical).then(|| text.parse().ok()).flatten()
}

/// The two-slot rule: the feature set a pool may have while a machine may
/// start from a slot carrying `one` or a slot carrying `other` -- the
/// older of the two, whose every feature both know.
#[must_use]
pub fn of_slots(one: FeatureSet, other: FeatureSet) -> FeatureSet {
    one.min(other)
}

/// The feature set a pool is created with: [`of_slots`] of the series the
/// image carries and the series its other slot carries, `other` -- the
/// image's own where the machine has no other slot's image yet: at its
/// first start, or for a pool the image is the first to declare, which no
/// slot before imports. An update's creation beside a slot before of an
/// older series is handed that slot's series by the act that reads it,
/// 47-trialstate's.
#[must_use]
pub fn created(other: Option<FeatureSet>) -> FeatureSet {
    of_slots(FeatureSet::CARRIED, other.unwrap_or(FeatureSet::CARRIED))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{CARRIED, FeatureSet, created, of_slots};
    use crate::pin::VERSION;

    /// Verifies: REQ-STORAGE-166 and decision 0054 (a pool is created with
    /// the feature set of the series the image carries). Technique:
    /// equivalence partitioning. Oracle: specification (the pin's release
    /// and OpenZFS's file of its series, `cmd/zpool/compatibility.d/
    /// openzfs-2.4` of OpenZFS 2.4.5).
    #[test]
    fn the_image_creates_pools_with_the_feature_set_of_the_series_it_carries() {
        let carried = FeatureSet::of_release(VERSION).expect("the pin names a release");
        assert_eq!(FeatureSet::read(CARRIED), Some(carried));
        assert_eq!(carried.name(), CARRIED);
        assert_eq!(FeatureSet::CARRIED, carried);
    }

    /// Verifies: roadmap M19.24 (a pool is created under the two-slot
    /// rule: the image's own set where no other slot's is known, else the
    /// older of the two). Technique: equivalence partitioning -- no other
    /// slot, an older one, the same, a newer one. Oracle: specification
    /// (decision 0054's fallback: the image before imports every pool).
    #[test]
    fn a_pool_is_created_with_the_older_of_the_image_s_series_and_the_other_slot_s() {
        let series = |name: &str| FeatureSet::read(name).expect("a series");
        assert_eq!(created(None).name(), CARRIED);
        assert_eq!(created(Some(series("openzfs-2.3"))).name(), "openzfs-2.3");
        assert_eq!(created(Some(FeatureSet::CARRIED)).name(), CARRIED);
        assert_eq!(created(Some(series("openzfs-2.5"))).name(), CARRIED);
    }

    /// Verifies: roadmap M19.24 (the two-slot rule: a feature enabled only
    /// once both slots' series know it). Technique: state transition over
    /// an update across a change of series -- both slots 2.4; the new
    /// image 2.5 on trial beside 2.4; blessed, 2.4 still the fallback; the
    /// next update, 2.5 on both -- and a major change. Oracle:
    /// specification (decision 0054's fallback: the image before imports
    /// every pool).
    #[test]
    fn a_pool_s_feature_set_is_raised_only_once_both_slots_carry_the_newer_series() {
        let series = |name: &str| FeatureSet::read(name).expect("a series");
        let (old, new) = (series("openzfs-2.4"), series("openzfs-2.5"));
        assert_eq!(of_slots(old, old), old);
        assert_eq!(of_slots(new, old), old, "on trial");
        assert_eq!(of_slots(old, new), old, "blessed, the old one the fallback");
        assert_eq!(of_slots(new, new), new, "the next update");
        assert_eq!(of_slots(series("openzfs-3.0"), new), new, "a major change");
        assert_eq!(of_slots(new, series("openzfs-2.10")).name(), "openzfs-2.5");
    }

    /// Verifies: roadmap M19.24 (the function names only OpenZFS's own
    /// files of a series). Technique: equivalence partitioning and
    /// boundary values of a name. Oracle: specification (zpoolprops(7):
    /// `off`, `legacy`, a list; the operating systems' variants of
    /// `cmd/zpool/compatibility.d`).
    #[test]
    fn only_a_file_of_a_series_is_read_and_a_release_gives_its_series() {
        for name in [
            "openzfs-2.4-linux",
            "openzfs-2.4,openzfs-2.3",
            "legacy",
            "off",
            "openzfs-2",
            "openzfs-02.4",
            "openzfs-2.4.5",
            "openzfs-+2.4",
            "openzfs-2.",
            "",
        ] {
            assert_eq!(FeatureSet::read(name), None, "{name}");
        }
        assert_eq!(
            FeatureSet::read("openzfs-2.0"),
            Some(FeatureSet { major: 2, minor: 0 })
        );
        for (release, series) in [("2.4.5", Some((2, 4))), ("2.10.0", Some((2, 10)))] {
            assert_eq!(
                FeatureSet::of_release(release),
                series.map(|(major, minor)| FeatureSet { major, minor })
            );
        }
        for release in ["2.4", "2.4.5.1", "2.4.x", "v2.4.5", "2.4.05"] {
            assert_eq!(FeatureSet::of_release(release), None, "{release}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: roadmap M19.24 (the two-slot rule). Technique:
        /// property. Oracle: invariant (the set is one of the two, older
        /// than or the same as each, whichever slot is which, and its name
        /// reads back as itself).
        #[test]
        fn the_two_slot_rule_gives_the_older_whichever_slot_is_which(
            a in (0_u16..50, 0_u16..50),
            b in (0_u16..50, 0_u16..50),
        ) {
            let one = FeatureSet { major: a.0, minor: a.1 };
            let other = FeatureSet { major: b.0, minor: b.1 };
            let set = of_slots(one, other);
            prop_assert_eq!(set, of_slots(other, one));
            prop_assert!(set <= one && set <= other);
            prop_assert!(set == one || set == other);
            prop_assert_eq!(FeatureSet::read(&set.name()), Some(set));
        }
    }
}
