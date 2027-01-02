// SPDX-License-Identifier: Apache-2.0

//! A recipe of the build facility ([decision 0056]) built outside any
//! image: what atomos's sysroot is laid from (`atomos-sysroot`, roadmap
//! M24.8).
//!
//! A recipe's result is the same wherever it is asked for: it is kept in the
//! step store under the key its module works out from everything it is made
//! of, so the result an image's step installs and the one asked for here are
//! one result where the keys are one. What differs is only who asks. An
//! image's build gives a step the facility over the indexes it verified;
//! here the facility is given over the indexes at the state a lock list of
//! its own names -- the archive's, from snapshot.debian.org where the
//! archive has moved on -- with every package of the recipe's environment
//! held to that list ([`crate::lock`]).
//!
//! The facility given here is an image's in everything but one: it signs no
//! module. A recipe that asks for a signature here is refused, so that only
//! a result that needs no key -- a userland -- is had this way.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use atomos_config::warnings::Warning;
use atomos_modulekit::facility::{Facility, Lay, Package, VARIANT};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_recipe::source::Source;
use atomos_recipe::value::Moment;

use crate::index::Catalogue;
use crate::lock::{Lock, Locking};
use crate::run::{Download, Supplied, Supplies};
use crate::store::Cache;

/// The largest release file or index fetched: what a build of an image
/// fetches them up to.
const FETCHED_AT_MOST: u64 = 256 << 20;

/// Where dpkg keeps what is installed: the one part of an environment a
/// lock list is held to ([`crate::manifest::installed`]).
const DPKG: &str = "var/lib/dpkg/status";

/// The name a refusal of the environment carries: the build outside any
/// image, where no image's step asked.
const ALONE: ModuleId = ModuleId::new("build");

/// What a recipe built here runs with.
#[derive(Clone, Copy)]
pub struct Means<'a> {
    /// The modules, whose package module says which archive the environment
    /// is laid from and carries its keyring.
    pub registry: &'a Registry,
    /// The store: the indexes read, the downloads and the results kept.
    pub cache: &'a Cache,
    /// The build sandbox, with a place to keep the packages it is handed.
    pub sandbox: &'a dyn Sandbox,
    /// Fetching a file of at most so many bytes: the archive's, and a
    /// source's list of checksums.
    pub download: &'a Download<'a>,
    /// Where the build machine reaches Debian's archives
    /// ([`crate::mirror`]).
    pub mirrors: &'a crate::mirror::Mirrors,
    /// What has a file of a known hash in its place: a package of the
    /// environment, or the recipe's source.
    pub files: &'a dyn crate::pool::Fetcher,
    /// How much the recipe's programs may write, each run of them (Q-308):
    /// the room of the step that builds it in an image.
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

/// What a recipe built here made, and the lock list it was made against.
#[derive(Debug)]
pub struct Made<T> {
    /// What the recipe answered.
    pub made: T,
    /// The lock list as the build leaves it, for a build that keeps it; none
    /// for one held to it.
    pub lock: Option<Lock>,
    /// What the build has to say: an archive that could not be asked, a lock
    /// list behind it.
    pub warnings: Vec<Warning>,
}

atomos_error::error! {
    /// Why a recipe could not be built here.
    #[derive(Debug)]
    pub enum Error {
        /// The archive's state could not be had.
        #[error(transparent)]
        Archive(Box<crate::build::Error>),
        /// The indexes could not be read.
        #[error(transparent)]
        Indexes(crate::index::Error),
        /// The recipe refused.
        #[error(transparent)]
        Recipe(atomos_modulekit::module::Error),
        /// The recipe laid no environment, so nothing could be held to the lock
        /// list.
        #[error("the recipe laid no environment to hold to the lock list for {0}")]
        Unlaid(String),
        /// The environment is not what its lock list pins.
        #[error(transparent)]
        Unlocked(crate::lock::Unlocked),
    }
}

/// The facility as given here: over the catalogue the lock list's state
/// verified, with no db key.
struct Alone<'a> {
    /// The indexes the lock list's state verified.
    supplies: &'a Supplies<'a>,
    /// The sandbox the environment is laid and built in, handed what the
    /// indexes name.
    supplied: Supplied<'a>,
    /// The store.
    cache: &'a Cache,
    /// Fetching a source's list of checksums.
    download: &'a Download<'a>,
    /// What has a source of a known hash.
    files: &'a dyn crate::pool::Fetcher,
    /// Whether every result is built anew, none taken from the store: a
    /// build that keeps its lock list, whose packages only a laid
    /// environment says.
    fresh: bool,
    /// What dpkg says the environment the recipe was held to installed.
    held: Mutex<Option<Rootfs>>,
}

impl Facility for Alone<'_> {
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
        crate::facility::packages(self.supplies.catalogue, self.supplies.universe, names)
    }

    /// The one store's, or laid and kept, as an image's step is given it
    /// ([`crate::environment`]), and what dpkg says of it noted, for the
    /// lock list to be held to.
    fn kept_environment(
        &self,
        (named, laying): (&[String], &[(ModuleId, [u8; 32])]),
        lay: &Lay<'_>,
    ) -> Result<(Rootfs, atomos_modulekit::facility::Made), atomos_modulekit::module::Error> {
        let state = crate::environment::State {
            catalogue: self.supplies.catalogue,
            universe: self.supplies.universe,
            epoch: self.supplies.epoch,
        };
        let laid = crate::environment::kept_or_laid(
            (self.cache, state),
            (VARIANT, named),
            (laying, lay),
            &self.supplied,
        )
        .map_err(|error| match error {
            crate::environment::Error::Unlaid(error) => error,
            other => atomos_modulekit::module::Error::sandboxed(
                ALONE,
                "the environment a recipe builds in",
                Refusal(atomos_error::said(&other)),
            ),
        })?;
        // dpkg's database alone, in a tree of its own: a fresh tree takes
        // a file at a fixed path, and one that did not would be an
        // environment noted as none, which `build` refuses (`Unlaid`).
        let path = format!("/{DPKG}");
        let status = laid.root.read(&path).and_then(|bytes| {
            let mut status = Rootfs::new();
            status.write(&path, bytes, 0o644).ok().map(|()| status)
        });
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = status;
        Ok((laid.root, laid.found.made()))
    }

    /// As an image's build takes it ([`crate::facility::Recipes::source`]):
    /// held to its project's word by the key and the tag object the base line
    /// carries for it.
    fn source(&self, source: &Source, release: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
        crate::facility::source(
            self.cache,
            (self.download, self.files),
            crate::facility::carried().release(source, release)?,
            SystemTime::now(),
        )
    }

    /// Built anew for a build that keeps its lock list, and kept.
    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, atomos_modulekit::facility::Made), atomos_modulekit::module::Error> {
        if self.fresh {
            // What the recipe uses and keeps while it is built is kept beside
            // its result, as an image's build keeps it (`facility::recipe`).
            let scope = self.cache.scope();
            let result = build()?;
            let references = scope.ended();
            crate::facility::keep(self.cache, recipe.1, (&result, &references));
            return Ok((result, atomos_modulekit::facility::Made::Built));
        }
        let (result, found, ()) = crate::facility::recipe(self.cache, recipe, build, |_| Ok(()))?;
        Ok((result, found.made()))
    }

    fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
        Err(Refusal(
            "a recipe built outside an image signs no module: no db key is given here".to_owned(),
        ))
    }

    fn environment(&self) -> &dyn Sandbox {
        &self.supplied
    }
}

/// `recipe` built against the archive at the state `locking` names -- held
/// to it, or keeping it -- with `means`: what it made, and the lock list.
///
/// Held to the lock list, a result kept from before is taken as it is: its
/// key already names every package of the environment it was built in, and
/// the lock list's state gives the same packages. Keeping the lock list --
/// raising it, or making it -- everything is built anew, and the lock list
/// written from the environment laid.
///
/// # Errors
///
/// [`Error`]: the archive or its indexes not had, the recipe's refusal, or
/// an environment other than the lock list pins.
pub fn build<T>(
    locking: &Locking,
    means: &Means<'_>,
    recipe: impl FnOnce(&dyn Facility) -> Result<T, atomos_modulekit::module::Error>,
) -> Result<Made<T>, Error> {
    let now = SystemTime::now();
    let fetch = |url: &str| (means.download)(url, FETCHED_AT_MOST);
    let (heard, origin, behind) = crate::lock::heard(
        (None, Some(locking)),
        (means.registry, means.cache),
        (true, means.mirrors),
        &fetch,
        now,
        &crate::snapshot::Patience::default(),
    )
    .map_err(|error| Error::Archive(Box::new(error)))?;
    // An index held to the hash its path names; the places passed over for
    // one are the build's to say, which this is not.
    let fetch = |url: &str| origin.fetch(url, &fetch, None).map(|(bytes, _)| bytes);
    let (catalogue, _): (Catalogue, _) =
        crate::index::read(&heard.indexes, means.cache, &fetch).map_err(Error::Indexes)?;
    let universe = crate::resolve::Universe::of(&catalogue);
    let packages = crate::recorded::Taken::new(None, &origin, means.files);
    let admitted = crate::lock::admitted(Some(locking));
    let supplies = Supplies {
        catalogue: &catalogue,
        universe: &universe,
        fetch: &packages,
        epoch: heard.asked.epoch(),
        admitted: admitted.as_ref(),
        recipes: None,
        downloads: None,
        usage: means.cache.usage(),
    };
    let alone = Alone {
        supplies: &supplies,
        supplied: Supplied {
            sandbox: means.sandbox,
            supplies: Some(&supplies),
            room: Some(means.room),
        },
        cache: means.cache,
        download: means.download,
        files: means.files,
        fresh: locking.mode == crate::lock::Mode::Kept,
        held: Mutex::new(None),
    };
    let made = recipe(&alone).map_err(Error::Recipe)?;
    let held = alone
        .held
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let lock = match held {
        Some(environment) => crate::lock::held(
            Some(locking),
            (&environment, &[]),
            &catalogue,
            (&heard.asked, &BTreeMap::new()),
        )
        .map_err(Error::Unlocked)?,
        // Kept from before: built against the environment its key names.
        None if locking.mode == crate::lock::Mode::Held => None,
        None => return Err(Error::Unlaid(locking.image.clone())),
    };
    Ok(Made {
        made,
        lock,
        warnings: behind.into_iter().collect(),
    })
}
