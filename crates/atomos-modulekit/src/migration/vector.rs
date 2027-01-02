// SPDX-License-Identifier: Apache-2.0

//! A build's generation vector: the generation of every stateful component
//! it carries (roadmap M16.2; atomos-migrations §2.5 point 1).
//!
//! Q-506 chained a machine's versions by one generation, the Debian release
//! a root was laid from. The planner chains them by all of them: OpenZFS,
//! atomos's release, and every component a module declares. Each
//! component says where a build carries it ([`Carrier`]), declared with the
//! component ([`crate::migration::Component::carried_by`]), and
//! [`Vector::carried`] is the one reader that turns what a build carries
//! into the vector -- for `atomos publish`'s chain of versions and for the
//! planner alike, so that no second reading of a generation exists.
//!
//! What a build carries is handed in by its caller: today the packages its
//! record names, each with the version dpkg installed. The composition
//! record of decision 0264 names the same packages as its components; once
//! a build writes it (roadmap M15.61), its caller hands them from there,
//! and nothing here changes.

use std::collections::BTreeMap;
use std::fmt;

use crate::migration::Component;
use crate::migration::names::{Generation, Name};

/// How many of a version's numbers a component's generation keeps: its
/// state format follows its major release, its minor, or its patch level.
///
/// A generation says which stored form a release reads; a floor within a
/// generation (etcd's 3.5.32) is a comparison of whole versions and belongs
/// to the row's [`crate::migration::rules::Compatibility`], so etcd is
/// carried at [`Self::Minor`] and its floor held there -- no second
/// granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Granularity {
    /// The first number: a Debian release (`13`), a PostgreSQL major.
    Major,
    /// The first two: a Kubernetes or an etcd minor (`1.37`, `3.6`), an
    /// OpenZFS release whose feature set is named by it (`openzfs-2.4`).
    Minor,
    /// The first three: a component whose stored form changes with its
    /// patch level.
    Patch,
}

impl Granularity {
    /// How many numbers it keeps.
    #[must_use]
    pub fn numbers(self) -> usize {
        match self {
            Self::Major => 1,
            Self::Minor => 2,
            Self::Patch => 3,
        }
    }

    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Major => "major",
            Self::Minor => "minor",
            Self::Patch => "patch",
        }
    }
}

/// Where a build carries a component, and how its generation is read from
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Carrier {
    /// The package of this name: its generation is the leading numbers of
    /// the upstream version dpkg installed -- the epoch and everything from
    /// the first character that is neither a digit nor a dot left out --,
    /// as many as `granularity` keeps.
    Package {
        /// The package's name.
        name: &'static str,
        /// How many of its version's numbers the generation keeps.
        granularity: Granularity,
    },
}

impl Carrier {
    /// The generation a carrier of version `version` says: none where the
    /// version has fewer leading numbers than the generation keeps, or a
    /// number beyond what a generation holds.
    #[must_use]
    pub fn generation(self, version: &str) -> Option<Generation> {
        let Self::Package { granularity, .. } = self;
        // Debian's form, [epoch:]upstream[-revision] (deb-version(7)): the
        // epoch orders a package's versions and says nothing of its
        // upstream's numbers.
        let upstream = version
            .split_once(':')
            .filter(|(epoch, _)| !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()))
            .map_or(version, |(_, upstream)| upstream);
        let leading = upstream
            .find(|character: char| !(character.is_ascii_digit() || character == '.'))
            .map_or(upstream, |end| &upstream[..end]);
        let mut parts = leading.split('.');
        let mut numbers = Vec::with_capacity(granularity.numbers());
        for _ in 0..granularity.numbers() {
            let part = parts.next().filter(|part| !part.is_empty())?;
            numbers.push(part.parse::<u32>().ok()?);
        }
        Some(Generation::of(&numbers))
    }
}

impl fmt::Display for Carrier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Package { name, granularity } = self;
        write!(
            formatter,
            "the {} of the package {name}",
            granularity.word()
        )
    }
}

/// The generation of each stateful component a build carries, by the
/// component's name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Vector(BTreeMap<Name, Generation>);

impl Vector {
    /// No component.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, and `component` at `generation`.
    #[must_use]
    pub fn with(mut self, component: Name, generation: Generation) -> Self {
        self.0.insert(component, generation);
        self
    }

    /// The generation of `component`, where it is carried.
    #[must_use]
    pub fn get(&self, component: Name) -> Option<Generation> {
        self.0.get(&component).copied()
    }

    /// Every component carried, with its generation, in the order of the
    /// components' names.
    pub fn iter(&self) -> impl Iterator<Item = (Name, Generation)> + '_ {
        self.0.iter().map(|(&name, &generation)| (name, generation))
    }

    /// Whether it holds no component.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The vector of a build that carries `packages`, each package's name
    /// with the version it installed, for the declared `components`: each
    /// that names a carrier, where the build carries it -- a machine without
    /// a pool carries no OpenZFS, and its vector has none.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], for the first component, by name, whose carrier is
    /// carried at a version no generation can be read from.
    pub fn carried<'a, 'v>(
        components: impl IntoIterator<Item = &'a Component>,
        packages: impl Fn(&str) -> Option<&'v str>,
    ) -> Result<Self, Unreadable> {
        let mut vector = Self::new();
        let mut carried: Vec<(&Component, Carrier)> = components
            .into_iter()
            .filter_map(|component| Some((component, component.carrier()?)))
            .collect();
        carried.sort_by_key(|(component, _)| component.name());
        for (component, carrier) in carried {
            let Carrier::Package { name, .. } = carrier;
            let Some(version) = packages(name) else {
                continue;
            };
            let generation = carrier.generation(version).ok_or_else(|| Unreadable {
                component: component.name(),
                carrier,
                version: version.to_owned(),
            })?;
            vector.0.insert(component.name(), generation);
        }
        Ok(vector)
    }
}

impl FromIterator<(Name, Generation)> for Vector {
    fn from_iter<T: IntoIterator<Item = (Name, Generation)>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl fmt::Display for Vector {
    /// `name=generation` for each component, separated by blanks, in the
    /// order of the components' names: one spelling for one vector.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (name, generation)) in self.iter().enumerate() {
            if index > 0 {
                formatter.write_str(" ")?;
            }
            write!(formatter, "{name}={generation}")?;
        }
        Ok(())
    }
}

atomos_error::error! {
    /// A component whose carrier a build carries at a version no generation can
    /// be read from.
    #[error(
        "{component}'s generation is {carrier}, and the build carries it at {version:?}, which has \
         too few leading numbers or one too large"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unreadable {
        /// The component.
        pub component: Name,
        /// Where it is carried.
        pub carrier: Carrier,
        /// The version the build carries.
        pub version: String,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Carrier, Granularity, Unreadable, Vector};
    use crate::migration::Component;
    use crate::migration::names::{Generation, Name};
    use crate::migration::rules::Compatibility;

    fn package(name: &'static str, granularity: Granularity) -> Carrier {
        Carrier::Package { name, granularity }
    }

    /// Verifies: REQ-MIGRATIONS-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_package_s_version_says_the_generation_its_granularity_keeps() {
        // Partition over Debian's version forms (deb-version(7)): plain,
        // with an epoch, with a revision, with a suffix after the numbers,
        // a native package's point release; and each granularity.
        let cases = [
            ("13.8", Granularity::Major, Some(&[13][..])),
            ("13.8+deb13u1", Granularity::Major, Some(&[13][..])),
            ("1:2.4.5-1", Granularity::Minor, Some(&[2, 4][..])),
            ("2.4.5-1", Granularity::Patch, Some(&[2, 4, 5][..])),
            ("3.5.32~rc1", Granularity::Patch, Some(&[3, 5, 32][..])),
            // Refused classes: too few numbers, an empty part, no number,
            // a number past u32, an epoch that is no number.
            ("13", Granularity::Minor, None),
            ("2..4", Granularity::Minor, None),
            ("trixie", Granularity::Major, None),
            ("4294967296.1", Granularity::Major, None),
            ("a:2.4", Granularity::Major, None),
            ("", Granularity::Major, None),
        ];
        for (version, granularity, expected) in cases {
            assert_eq!(
                package("p", granularity).generation(version),
                expected.map(Generation::of),
                "{version} {granularity:?}"
            );
        }
        // Boundary: the largest number a generation holds.
        assert_eq!(
            package("p", Granularity::Major).generation("4294967295"),
            Some(Generation::of(&[u32::MAX]))
        );
    }

    /// Verifies: REQ-MIGRATIONS-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_build_s_vector_holds_each_carried_component_and_no_other() {
        let release = Component::new(Name::new("release"), Compatibility::OWN)
            .carried_by(package("base-files", Granularity::Major));
        let pools = Component::new(Name::new("pools"), Compatibility::OWN)
            .carried_by(package("pools-utils", Granularity::Minor));
        // A component no image carries (a test component's): never read.
        let unread = Component::new(Name::new("unread"), Compatibility::OWN);
        let packages: BTreeMap<&str, &str> = [("base-files", "13.8"), ("unread", "1")].into();
        let vector = Vector::carried([&pools, &release, &unread], |name| {
            packages.get(name).copied()
        });
        // A machine without a pool carries no pools' component.
        assert_eq!(
            vector,
            Ok(Vector::new().with(Name::new("release"), Generation::of(&[13])))
        );
        assert_eq!(
            vector.map(|vector| vector.to_string()),
            Ok("release=13".to_owned())
        );
        let unreadable: BTreeMap<&str, &str> =
            [("base-files", "13.8"), ("pools-utils", "2")].into();
        assert_eq!(
            Vector::carried([&release, &pools], |name| unreadable.get(name).copied()),
            Err(Unreadable {
                component: Name::new("pools"),
                carrier: package("pools-utils", Granularity::Minor),
                version: "2".to_owned(),
            })
        );
    }

    /// Verifies: REQ-MIGRATIONS-55. Technique: partition. Oracle: specification.
    #[test]
    fn a_vector_is_said_by_its_components_in_the_order_of_their_names() {
        let vector: Vector = [
            (Name::new("zeta"), Generation::of(&[1, 2])),
            (Name::new("alpha"), Generation::of(&[3])),
        ]
        .into_iter()
        .collect();
        assert_eq!(vector.to_string(), "alpha=3 zeta=1.2");
        assert!(!vector.is_empty());
        assert!(Vector::new().is_empty());
        assert_eq!(vector.get(Name::new("alpha")), Some(Generation::of(&[3])));
        assert_eq!(vector.get(Name::new("beta")), None);
        assert_eq!(
            package("zfs", Granularity::Minor).to_string(),
            "the minor of the package zfs"
        );
        // Each granularity's word, as the canonical form writes it.
        assert_eq!(
            [Granularity::Major, Granularity::Minor, Granularity::Patch].map(Granularity::word),
            ["major", "minor", "patch"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MIGRATIONS-55. Technique: property. Oracle: relation.
        #[test]
        fn a_version_written_from_numbers_reads_back_as_their_leading_ones(
            numbers in proptest::collection::vec(0_u32..100_000, 1..=4),
            epoch in proptest::option::of(0_u32..10),
            revision in proptest::option::of("[a-z0-9+~]{1,6}"),
        ) {
            // Round trip: the upstream numbers written in Debian's form,
            // read at each granularity they reach.
            let mut version = numbers.iter().map(u32::to_string).collect::<Vec<_>>().join(".");
            if let Some(epoch) = epoch {
                version = format!("{epoch}:{version}");
            }
            if let Some(revision) = revision {
                version = format!("{version}-{revision}");
            }
            for granularity in [Granularity::Major, Granularity::Minor, Granularity::Patch] {
                let expected = (numbers.len() >= granularity.numbers())
                    .then(|| Generation::of(&numbers[..granularity.numbers()]));
                prop_assert_eq!(package("p", granularity).generation(&version), expected);
            }
        }
    }
}
