// SPDX-License-Identifier: Apache-2.0

//! A Debian environment: a root laid from Debian's packages -- a variant
//! and the packages named -- at the state of the archive a lock list pins,
//! and kept in the store under the key of exactly those packages (the
//! owner, 2026-12-24, D-20261224-0205; [decision 0055]).
//!
//! What a build of atomos's own runs in is one of these: the image programs
//! are to be compiled in one ([decision 0045], roadmap M2.2), and Debian
//! stable is the build environment of the base's GNU part and the start of
//! a person's development environment. Every image's root is laid by the
//! same code, the package module's, as its first step; this is that root
//! outside an image, as a function of its inputs.
//!
//! ## One way, end to end
//!
//! 1. **The archive's state**, verified ([`crate::lock::heard`]): the signed
//!    release files, each `InRelease` held to the keyring the package
//!    module carries by atomos's own OpenPGP reader and to its
//!    `Valid-Until`; the archive as it is where its state is the lock list's,
//!    and snapshot.debian.org's copy of that state where the archive has
//!    moved on.
//! 2. **The indexes**, each fetched by its hash and held to it twice, packed
//!    and unpacked ([`crate::index::read`]).
//! 3. **The packages**, chosen by the resolver ([`packages`]): those the
//!    variant starts from, the names, and what they need -- each by version
//!    and by the SHA-256 the index names.
//! 4. **The key** ([`key`]): the epochs of the modules that lay it, the
//!    variant, the archive's state's date every program run in it stamps
//!    (Q-277), and every package of the list, and nothing else. An update
//!    to a package the environment does not hold rebuilds nothing while the
//!    state's date stays; one it holds is a new key.
//! 5. **The root**, from the store where an earlier build kept it under the
//!    key, or laid ([`Lay`]: the essential packages' files laid, then dpkg in
//!    the build sandbox, debootstrap's and mmdebstrap's order) -- the store
//!    every recipe's result is kept in, one store (D-20261224-0138-5).
//! 6. **Held to its list**, package for package, as its dpkg database names
//!    them, and only then kept: a root that holds a package the list does
//!    not name, or lacks one it names, is refused, since it would be kept
//!    under a key that does not say what it is. Kept aside and renamed into
//!    place, so that a run cut off leaves nothing under the key; and the key
//!    held while it is laid, so that two builds at once lay it once.
//!
//! ## Against mmdebstrap
//!
//! The order is mmdebstrap's: the essential packages' files laid as their
//! `data.tar` has them, one `dpkg --install --force-depends` of them all,
//! and the rest after them. What differs, each measured in measurement
//! 0330: no apt anywhere -- the resolver, the verification and the fetch are
//! atomos's own, each package fetched in parallel and held to its hash; no
//! sync -- dpkg runs over the sandbox's `volatile` overlay, whose sync calls
//! are no-ops ([measurement 0091]); a state pinned by a lock list rather
//! than a snapshot's address; and a second run with the same packages is a
//! look in the store.
//!
//! [decision 0045]: ../../../docs/decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md
//! [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md
//! [measurement 0091]: ../../../docs/measurements/0091-a-root-from-debians-packages.md

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use atomos_config::warnings::Warning;
use atomos_cryptography::digest::Framed;
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::{Lay, Made, Package};
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Sandbox;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::written::Written;

use crate::index::Catalogue;
use crate::lock::{Lock, Locking};
use crate::manifest::Package as Installed;
use crate::progress::{Progress, stage};
use crate::run::{Download, Supplied, Supplies};
use crate::store::Cache;

/// The largest release file or index fetched: what a build of an image
/// fetches them up to.
const FETCHED_AT_MOST: u64 = 256 << 20;

/// The stages of laying an environment, in order, each with its limit
/// (decision 0051): what a caller shows as part of its route. The release
/// files' and the indexes' may wait for snapshot.debian.org's import of the
/// state the environment's lock list names, and each holds the whole wait
/// besides its own work ([`crate::snapshot::Patience::MOST`]), as an
/// image's do ([`crate::progress`]) -- always, as the list is one constant
/// every caller shows before a lock list is read, and only the first build
/// of a lock list names no state.
pub const STAGES: [(&str, Limit); 3] = [
    (
        "Verify signed Debian archive release",
        Limit::seconds(5 * 60 + crate::snapshot::Patience::MOST.as_secs()),
    ),
    (
        "Read package indexes",
        Limit::seconds(10 * 60 + crate::snapshot::Patience::MOST.as_secs()),
    ),
    (
        "Lay the Debian environment, or take it from the store",
        Limit::minutes(40),
    ),
];

/// What an environment is: the packages, and the state of the archive they
/// are taken at.
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The packages it starts from.
    pub variant: Variant,
    /// The packages installed into it, each with what it needs.
    pub names: &'a [String],
    /// Its lock list, and how it is taken: held to it for what is
    /// published, kept -- its state taken from the archive now where it
    /// names none -- where it is made or raised.
    pub locking: &'a Locking,
}

/// What an environment is laid with.
#[derive(Clone, Copy)]
pub struct Means<'a> {
    /// The modules, whose package module says which archive the
    /// environment is laid from, carries its keyring, and whose epoch is
    /// the laying's in the key.
    pub registry: &'a Registry,
    /// The store: the indexes read, the packages kept, and the environment
    /// kept under its key.
    pub cache: &'a Cache,
    /// The build sandbox: [`crate::sandbox::Sandbox`], with a place to keep
    /// the packages it is handed.
    pub sandbox: &'a dyn Sandbox,
    /// Fetching a release file or an index of at most so many bytes.
    pub download: &'a Download<'a>,
    /// Where the build machine reaches Debian's archives
    /// ([`crate::mirror`]).
    pub mirrors: &'a crate::mirror::Mirrors,
    /// What has a package in the pool: the invocation's fetch scheduler
    /// ([`atomos_oci::fetch::Fetcher`]), as an image's packages are fetched.
    pub packages: &'a dyn crate::pool::Fetcher,
    /// Laying it.
    pub lay: &'a Lay<'a>,
    /// How much the programs that lay it may write, each run of them
    /// (Q-308).
    pub room: Room,
}

impl std::fmt::Debug for Means<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Means")
            .field("cache", self.cache)
            .finish_non_exhaustive()
    }
}

/// An environment, as it was laid or taken from the store.
#[derive(Debug)]
pub struct Environment {
    /// The root.
    pub root: Rootfs,
    /// The digest it is kept under, its key ([`key`]).
    pub digest: [u8; 32],
    /// Every package of it, in the order of their names.
    pub packages: Vec<Package>,
    /// Whether it was taken from the store or laid.
    pub made: Made,
    /// Every package its dpkg database names, as the build's record names
    /// one.
    pub installed: Vec<Installed>,
    /// Its lock list, as the root leaves it: none where it was laid from no
    /// lock list's state.
    pub lock: Option<Lock>,
    /// The archive's state as a moment, in seconds since the epoch: what
    /// every program run in it is given as `SOURCE_DATE_EPOCH` (Q-277).
    pub epoch: Option<u64>,
    /// What laying it noticed and did not refuse: a list behind the security
    /// archive, an archive that could not be asked.
    pub warnings: Vec<Warning>,
}

atomos_error::error! {
    /// What can go wrong laying an environment.
    #[derive(Debug)]
    pub enum Error {
        /// The archive's state could not be had.
        #[error(transparent)]
        Archive(Box<crate::build::Error>),
        /// The archive gave no answer that verified, and none was remembered.
        #[error("{asked}: no answer that verified, and none from before: {why}")]
        Unasked {
            /// What was asked, in words.
            asked: String,
            /// Why there is no answer.
            why: String,
        },
        /// The indexes could not be read.
        #[error(transparent)]
        Indexes(crate::index::Error),
        /// The packages could not be chosen.
        #[error("the {variant} environment of {names}")]
        Unresolved {
            /// The variant.
            variant: &'static str,
            /// The names asked for, apart by spaces.
            names: String,
            /// Why.
            #[source]
            why: crate::resolve::Error,
        },
        /// The root could not be laid, or the store, its recipes served only,
        /// holds none ([`crate::facility::recipe`]).
        #[error("laying the Debian environment")]
        Unlaid(#[from] atomos_modulekit::module::Error),
        /// The root holds a package its list does not name.
        #[error(
            "the environment holds {0}, which the list of its packages does not name: it would be \
             kept under a key that leaves out what made it"
        )]
        Unlisted(String),
        /// The root lacks a package its list names.
        #[error(
            "the environment lacks {0}, which the list of its packages names: it would be kept \
             under a key that names what it does not hold"
        )]
        Missing(String),
        /// The root is not what its lock list pins.
        #[error(transparent)]
        Unlocked(crate::lock::Unlocked),
        /// The root's dpkg database does not read.
        #[error("the environment's dpkg database")]
        Database(#[source] atomos_debian::status::Error),
    }
}

/// Every package of an environment of `variant` with `names` installed into
/// it, as the resolver chooses them from `universe`
/// ([`crate::resolve::environment`]), each with the SHA-256 `catalogue`
/// names. In the order of their names.
///
/// # Errors
///
/// The resolver's: a name no index names, a relationship nothing satisfies.
pub fn packages(
    catalogue: &Catalogue,
    universe: &crate::resolve::Universe<'_>,
    variant: Variant,
    names: &[String],
) -> Result<Vec<Package>, crate::resolve::Error> {
    let chosen = crate::resolve::environment(universe, variant, names)?;
    Ok(chosen
        .into_iter()
        .map(|chosen| Package {
            sha256: catalogue
                .entry(&chosen.name, &chosen.version, &chosen.architecture)
                .map_or_else(String::new, |entry| entry.sha256.clone()),
            name: chosen.name,
            version: chosen.version,
            architecture: chosen.architecture,
        })
        .collect())
}

/// The key an environment of `variant` holding `packages` is kept under,
/// laid by the modules `laying` names, each by its id and its epoch, at the
/// archive's state dated `dated` -- the moment every program run in it
/// stamps, `/etc/shadow`'s days among them, so a part of what it holds: one
/// framed digest of the four, each package a line of its name, version,
/// architecture and SHA-256. Nothing else -- not the archive's other
/// packages, the day it is laid, the machine or the order the names were
/// asked in -- reaches it.
#[must_use]
pub fn key(
    laying: &[(ModuleId, [u8; 32])],
    (variant, dated): (Variant, Option<u64>),
    packages: &[Package],
) -> [u8; 32] {
    let mut key = Framed::new("atomos debian environment");
    for (id, epoch) in laying {
        key.field(id.word().as_bytes()).field(epoch);
    }
    key.field(variant.word().as_bytes());
    // None is the empty field, apart from any date's eight bytes.
    key.field(dated.map(u64::to_le_bytes).as_slice().as_flattened());
    for package in packages {
        key.field(package.line().as_bytes());
    }
    key.finish()
}

/// The environment `wanted` asks for, laid or taken from the store, each
/// of [`STAGES`] told to `progress` as it begins and ends, counted from
/// nought.
///
/// # Errors
///
/// [`Error`], naming the stage's part that failed and what it said.
pub fn laid(
    wanted: &Wanted<'_>,
    means: &Means<'_>,
    progress: &dyn Progress,
) -> Result<Environment, Error> {
    let now = SystemTime::now();
    let fetch = |url: &str| (means.download)(url, FETCHED_AT_MOST);
    let (heard, origin, behind) = stage(progress, 0, || {
        crate::lock::heard(
            (None, Some(wanted.locking)),
            (means.registry, means.cache),
            (true, means.mirrors),
            &fetch,
            now,
            &crate::snapshot::Patience::default(),
        )
        .map_err(|error| Error::Archive(Box::new(error)))
        .and_then(|(heard, origin, behind)| match heard.asked {
            // No verified answer, and none remembered: nothing to lay from
            // that anybody checked.
            crate::upstream::Asked::Unknown { source, why } => {
                Err(Error::Unasked { asked: source, why })
            }
            _ => Ok((heard, origin, behind)),
        })
    })?;
    // An index held to the hash its path names; the places passed over for
    // one are the build's to say, which this is not.
    let fetch = |path: &str| origin.fetch(path, &fetch, None).map(|(bytes, _)| bytes);
    let (catalogue, _) = stage(progress, 1, || {
        crate::index::read(&heard.indexes, means.cache, &fetch).map_err(Error::Indexes)
    })?;
    let universe = crate::resolve::Universe::of(&catalogue);
    let epoch = heard.asked.epoch();
    let laid = stage(progress, 2, || {
        let fetched = crate::recorded::Taken::new(None, &origin, means.packages);
        let admitted = crate::lock::admitted(Some(wanted.locking));
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &universe,
            fetch: &fetched,
            epoch,
            admitted: admitted.as_ref(),
            recipes: None,
            downloads: None,
            usage: means.cache.usage(),
        };
        let sandbox = Supplied {
            sandbox: means.sandbox,
            supplies: Some(&supplies),
            room: Some(means.room),
        };
        kept_or_laid(
            (
                means.cache,
                State {
                    catalogue: &catalogue,
                    universe: &universe,
                    epoch,
                },
            ),
            (wanted.variant, wanted.names),
            (&laying(means.registry), means.lay),
            &sandbox,
        )
    })?;
    let lock = crate::lock::held(
        Some(wanted.locking),
        (&laid.root, &[]),
        &catalogue,
        (&heard.asked, &BTreeMap::new()),
    )
    .map_err(Error::Unlocked)?;
    Ok(Environment {
        root: laid.root,
        digest: laid.digest,
        packages: laid.packages,
        made: laid.found.made(),
        installed: laid.installed,
        lock,
        epoch,
        warnings: heard.asked.warning().into_iter().chain(behind).collect(),
    })
}

/// The archive's state an environment is laid at: its packages as the
/// indexes a build verified name them, and the moment every program run in
/// it stamps (Q-277).
#[derive(Clone, Copy)]
pub(crate) struct State<'a> {
    /// The indexes' packages.
    pub(crate) catalogue: &'a Catalogue,
    /// The same, as the resolver reads them.
    pub(crate) universe: &'a crate::resolve::Universe<'a>,
    /// The state's date, in seconds since the epoch, where it has one.
    pub(crate) epoch: Option<u64>,
}

/// An environment as [`kept_or_laid`] hands it back.
pub(crate) struct Laid {
    /// The root.
    pub(crate) root: Rootfs,
    /// The key it is kept under.
    pub(crate) digest: [u8; 32],
    /// Every package of it, in the order of their names.
    pub(crate) packages: Vec<Package>,
    /// What it is, as the store's journal and a build's record name it.
    pub(crate) what: String,
    /// Whether it was taken from the store, or laid and why.
    pub(crate) found: crate::facility::Found,
    /// Every package its dpkg database names.
    pub(crate) installed: Vec<Installed>,
}

/// The environment of `variant` with `names` installed into it, at
/// `state`: the packages chosen, then what `cache` kept under their key
/// ([`key`]), or what `lay` -- the code of the modules `laying` names, by
/// id and epoch -- lays in `sandbox`, kept there. Held to its list either
/// way, and before it is kept, so that the store holds nothing under the
/// key that is not what the key names. Through
/// [`crate::facility::recipe`], the one place every result of the store
/// passes: the key held while it is laid, so that two builds at once lay it
/// once, the laying a span of a command's timeline, a run cut off leaving
/// nothing under the key, and a store that cannot keep it costing only the
/// next build its laying.
///
/// # Errors
///
/// [`Error::Unresolved`], [`Error::Unlaid`] (what `lay` said, or the store's
/// refusal where its recipes are served only), and
/// [`Error::Database`], [`Error::Unlisted`] or [`Error::Missing`] for a root
/// that is not its list.
pub(crate) fn kept_or_laid(
    (cache, state): (&Cache, State<'_>),
    (variant, names): (Variant, &[String]),
    (laying, lay): (&[(ModuleId, [u8; 32])], &Lay<'_>),
    sandbox: &dyn Sandbox,
) -> Result<Laid, Error> {
    let listed = packages(state.catalogue, state.universe, variant, names).map_err(|why| {
        Error::Unresolved {
            variant: variant.word(),
            names: names.join(" "),
            why,
        }
    })?;
    let digest = key(laying, (variant, state.epoch), &listed);
    let what = format!(
        "the Debian environment ({}, {} packages)",
        variant.word(),
        listed.len()
    );
    let laid = || -> Result<Rootfs, Error> {
        let mut root = Rootfs::new();
        // The laying reads no project's sources: the packages are the
        // archive's, and what the package module writes beside them is its
        // own.
        let sources = Sources::new(std::path::PathBuf::new());
        let written = Written::default();
        let mut into = Build {
            image: &mut root,
            sources: &sources,
            sandbox,
            written: &written,
        };
        lay(&mut into, variant, names).map_err(Error::Unlaid)?;
        Ok(root)
    };
    let held = |root: &Rootfs| -> Result<Vec<Installed>, Error> {
        let installed =
            crate::manifest::installed(root, state.catalogue, &[]).map_err(Error::Database)?;
        held_to(&installed, &listed)?;
        Ok(installed)
    };
    let (root, found, installed) = crate::facility::recipe(cache, (&what, &digest), laid, held)?;
    Ok(Laid {
        root,
        digest,
        packages: listed,
        what,
        found,
        installed,
    })
}

/// Whether `installed`, what an environment's dpkg database names, is
/// `listed`, package for package, by name, architecture and version.
///
/// # Errors
///
/// [`Error::Unlisted`] naming the first package it holds beyond the list,
/// or [`Error::Missing`] the first it lacks.
fn held_to(installed: &[Installed], listed: &[Package]) -> Result<(), Error> {
    let held: BTreeSet<String> = installed
        .iter()
        .map(|package| {
            format!(
                "{} {} ({})",
                package.name, package.version, package.architecture
            )
        })
        .collect();
    let named: BTreeSet<String> = listed
        .iter()
        .map(|package| {
            format!(
                "{} {} ({})",
                package.name, package.version, package.architecture
            )
        })
        .collect();
    if let Some(beyond) = held.difference(&named).next() {
        return Err(Error::Unlisted(beyond.clone()));
    }
    if let Some(lacking) = named.difference(&held).next() {
        return Err(Error::Missing(lacking.clone()));
    }
    Ok(())
}

/// The modules that lay the environment, by id and epoch: those that name
/// the archive, whose code the laying is ([`Means::registry`]).
fn laying(registry: &Registry) -> Vec<(ModuleId, [u8; 32])> {
    registry
        .derived()
        .filter(|(module, _)| module.upstream().is_some())
        .map(|(module, derived)| (module.id(), derived.epoch))
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::facility::Package;
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::packages::Variant;
    use proptest::prelude::*;

    use super::key;

    fn package(name: &str, version: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: sha256.to_owned(),
        }
    }

    #[test]
    fn each_stage_that_may_wait_for_snapshot_debian_org_holds_the_whole_wait() {
        let most = crate::snapshot::Patience::MOST;
        // Its own work besides: more than the wait.
        let [release, indexes, _] = super::STAGES.map(|(_, limit)| limit.duration());
        assert!(release > most && indexes > most, "{release:?}, {indexes:?}");
    }

    /// The laying modules of one archive module, `apt`, at the epoch of sevens.
    const APT: &[(ModuleId, [u8; 32])] = &[(ModuleId::new("apt"), [7; 32])];

    /// The archive's state's date the lists are laid at.
    const DATED: Option<u64> = Some(1_790_812_800);

    /// Equivalence classes of what a key is made of: each of the laying
    /// modules' ids and epochs, the variant, the state's date or none, a
    /// package's name, version and checksum, and the list's length, changed
    /// alone, is another key;
    /// nothing else is.
    #[test]
    fn a_key_is_another_for_each_input_changed_alone_and_the_same_for_the_same() {
        let list = [package("dash", "0.5", "aa"), package("dpkg", "1.22", "bb")];
        let base = key(APT, (Variant::Essential, DATED), &list);
        assert_eq!(base, key(APT, (Variant::Essential, DATED), &list.clone()));
        let others = [
            key(
                &[(ModuleId::new("apt"), [8; 32])],
                (Variant::Essential, DATED),
                &list,
            ),
            key(
                &[(ModuleId::new("deb"), [7; 32])],
                (Variant::Essential, DATED),
                &list,
            ),
            key(&[], (Variant::Essential, DATED), &list),
            key(APT, (Variant::Required, DATED), &list),
            key(APT, (Variant::Essential, Some(1_790_812_801)), &list),
            key(APT, (Variant::Essential, None), &list),
            key(APT, (Variant::Essential, DATED), &list[..1]),
            key(
                APT,
                (Variant::Essential, DATED),
                &[package("dash", "0.5", "aa"), package("dpkg", "1.23", "bb")],
            ),
            key(
                APT,
                (Variant::Essential, DATED),
                &[package("dash", "0.5", "aa"), package("dpkg", "1.22", "bc")],
            ),
            key(
                APT,
                (Variant::Essential, DATED),
                &[package("dash", "0.5", "aa"), package("dpkh", "1.22", "bb")],
            ),
        ];
        for (at, other) in others.iter().enumerate() {
            assert_ne!(*other, base, "change {at}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A field's boundary cannot move into the next: two lists that
        /// spell the same characters apart differently are two keys.
        #[test]
        fn a_key_tells_lists_apart_whose_fields_spell_the_same_characters(
            one in "[a-z]{1,6}",
            two in "[a-z]{1,6}",
        ) {
            let joined = [package(&format!("{one}{two}"), "1", "aa")];
            let apart = [package(&one, "1", "aa"), package(&two, "1", "aa")];
            prop_assert_ne!(
                key(APT, (Variant::Required, DATED), &joined),
                key(APT, (Variant::Required, DATED), &apart)
            );
        }
    }
}
