// SPDX-License-Identifier: Apache-2.0

//! Doing what the plan says.
//!
//! The plan decided everything; this does it. That split is why a failure here
//! is short to describe — the step, the module, and what the module said —
//! rather than a trace through a planner that was still making decisions while
//! it worked.
//!
//! Steps run in the order the plan lists them, one at a time. §14 says the
//! build is linear to begin with and that parallelism arrives only when a
//! measurement shows it pays; a build that is hard to follow is a build nobody
//! can debug, and that cost comes first.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Download as Downloading, Downloads};
use atomos_modulekit::effects::Places;
use atomos_modulekit::facility::{Facility, Package, Pinned};
use atomos_modulekit::packages::{Built, Chosen, Packages, Root};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Looked, Rootfs};
use atomos_modulekit::sandbox::{Refusal, Sandbox, Wanted};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::{Declared, Step};
use atomos_modulekit::written::Written;

use crate::index::Catalogue;
use crate::miss::Miss;
use crate::plan::{Plan, Planned};
use crate::progress::{Ended, Progress, Silent};
use crate::store::{Cache, Unstored};

/// What went wrong while building.
///
/// Where a step was declared is boxed in each variant that carries it: it is
/// there for the message, and unboxed it would make every `Result` this
/// module returns larger than a failure is worth.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A step names a module the registry does not have.
    ///
    /// Only possible if the plan and the registry came from different places,
    /// which is worth saying rather than treating as impossible.
    #[error(
        "step {position} of {total} names the module {module:?}, which is not registered. \
         The plan and the modules available to this build do not match"
    )]
    Unknown {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it named.
        module: &'static str,
    },

    /// A module wrote where a package's units live.
    ///
    /// §12a, and it is the one rule in this project that is not negotiable: a
    /// unit a package shipped stays as it was shipped. Whether it *starts* is
    /// this project's business and lives in `/etc`; the file itself is the
    /// distribution's.
    #[error(
        "the {module} module wrote /{path}{}, where the units a package installed live. §12a: a \
         unit a package shipped stays as it was shipped -- what this project decides is whether \
         it starts, which is a link under /etc/systemd/system and what `systemctl enable` and \
         `disable` write. A project that edits the distribution's units has taken over their \
         maintenance without saying so, and every upgrade becomes a merge",
        crate::plan::declared_as(.declared.as_deref())
    )]
    PackagedUnit {
        /// Which module.
        module: &'static str,
        /// The path, as the image keys it.
        path: String,
        /// Where the configuration asked for the step.
        declared: Option<Box<Declared>>,
    },

    /// A module wrote over a file another module wrote.
    #[error(
        "{module} writes /{path}{}, which {first} wrote first. One file has one writer (§11c): \
         which of the two the machine got would depend on the order the steps ran in. If one \
         of them is a `files` copy, leave the path to the module that generates it",
        crate::plan::declared_as(.declared.as_deref())
    )]
    Overwrites {
        /// The module that wrote second.
        module: &'static str,
        /// The path, as the image keys it.
        path: String,
        /// The module that wrote it first.
        first: &'static str,
        /// Where the configuration asked for the step that wrote second.
        declared: Option<Box<Declared>>,
    },

    /// A module took away a file another module wrote.
    #[error(
        "{module} removes /{path}{}, which {first} wrote. One file has one writer (§11c): \
         whether the machine has it would depend on the order the steps ran in. Leave it to \
         {first}, which is where the configuration decides it",
        crate::plan::declared_as(.declared.as_deref())
    )]
    Removes {
        /// The module that removed it.
        module: &'static str,
        /// The path, as the image keys it.
        path: String,
        /// The module that wrote it.
        first: &'static str,
        /// Where the configuration asked for the step that removed it.
        declared: Option<Box<Declared>>,
    },

    /// A step touched the image where it did not declare it would (Q-106).
    #[error(
        "the {module} module {did}{}. The order steps run in is worked out from what each \
         declares it reads and writes (Q-106), so a step that goes outside that ran where \
         nothing checked it could: say it in the step",
        crate::plan::declared_as(.declared.as_deref())
    )]
    Undeclared {
        /// Which module.
        module: &'static str,
        /// What it did, and where.
        did: String,
        /// Where the configuration asked for the step.
        declared: Option<Box<Declared>>,
    },

    /// A step's result read back from the cache and could not be put back,
    /// part of the way through.
    #[error(
        "step {position} of {total}, {summary:?}{}, could not be taken from the cache: {stopped}. \
         The image is changed part of the way, so the build stops rather than run the step \
         over it. Build again with --fresh to do the step's work instead -- and report it: a \
         result that reads back whole should go back whole",
        crate::plan::declared_as(.declared.as_deref())
    )]
    Restore {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it was doing, in the module's own words.
        summary: String,
        /// Where the configuration asked for it.
        declared: Option<Box<Declared>>,
        /// Where it stopped. In the message rather than the error's cause,
        /// because the remedy has to come after it -- and as a cause it would
        /// be said twice.
        stopped: crate::layer::Error,
    },

    /// A module failed.
    #[error("step {position} of {total}, {summary:?}{}", crate::plan::declared_as(.declared.as_deref()))]
    Step {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it was doing, in the module's own words.
        summary: String,
        /// Where the configuration asked for it (§6).
        declared: Option<Box<Declared>>,
        /// What the module said.
        #[source]
        source: atomos_modulekit::module::Error,
    },
}

/// Where a package's own units live, and where nothing of ours writes.
///
/// Both spellings, because `/lib` is a link to `usr/lib` on a Debian machine and
/// a path written either way reaches the same file.
const PACKAGED_UNITS: &[&str] = &["usr/lib/systemd/system/", "lib/systemd/system/"];

/// The first path among these that belongs to a package's units, if any.
fn a_packaged_unit(changed: &std::collections::BTreeSet<String>) -> Option<String> {
    changed
        .iter()
        .find(|path| {
            PACKAGED_UNITS
                .iter()
                .any(|packaged| path.starts_with(packaged))
        })
        .cloned()
}

/// What a build did, for the log and for the manifest.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Report {
    /// The steps that ran, in order.
    pub ran: Vec<String>,

    /// The steps that did not have to, because the cache had their result.
    pub reused: Vec<String>,

    /// For every step of the plan, in its order: whether its result came from
    /// the cache. What a manifest records beside each step's key (§13).
    pub from_cache: Vec<bool>,

    /// For every step of the plan, in its order: the paths its module wrote
    /// itself -- as against what its programs did in the sandbox -- whether
    /// the step ran or came from the cache. What a module answers for
    /// (§11c), and what its golden files hold (Q-230).
    pub wrote: Vec<std::collections::BTreeSet<String>>,

    /// The steps whose result could not be kept, and why.
    ///
    /// Not a failure: a build that produced an image and could not write it
    /// down still produced the image. It is in the report because a build that
    /// silently caches nothing looks exactly like one that is slow for a
    /// reason nobody can see (§6a).
    pub unstored: Vec<Unstored>,

    /// For every step that ran, in the order of [`Self::ran`]: why, as far
    /// as the run knows it (Q-312) -- [`crate::miss::explained`] says the
    /// rest from the record of the build before.
    pub missed: Vec<crate::miss::Miss>,

    /// The packages atomos built that the steps installed, as the steps
    /// noted them, whether a step ran or came from the cache: what the
    /// build's record names each by, which no index does (Q-084). One per
    /// name and architecture, as dpkg holds one: a later step's note of the
    /// same package is the one that stands.
    pub built: Vec<Built>,
}

impl Report {
    /// What a step noted, taken out of the image, after what the steps before
    /// it noted.
    fn noted(&mut self, image: &mut Rootfs) {
        for built in image.take_built() {
            self.built.retain(|noted| {
                (&noted.name, &noted.architecture) != (&built.name, &built.architecture)
            });
            self.built.push(built);
        }
    }
}

/// What a build gives its steps' programs in place of a network (§15.5): the
/// packages the indexes it verified name, by where each file is, and a way to
/// fetch one -- given where and how large, answering the bytes.
#[derive(Clone, Copy)]
pub struct Supplies<'a> {
    /// What the indexes this build verified say of each package.
    pub catalogue: &'a Catalogue,
    /// The same, as the resolver reads it: each package's one candidate
    /// ([`crate::resolve`]).
    pub universe: &'a crate::resolve::Universe<'a>,
    /// What has a package in the pool: fetched where it is not there yet.
    pub fetch: &'a dyn crate::pool::Fetcher,
    /// The moment the programs stamp for now, in seconds since the epoch:
    /// the newest date of the archive's release files (Q-277), handed to
    /// each as `SOURCE_DATE_EPOCH` -- what `useradd` and `systemd-sysusers`
    /// write into `/etc/shadow`, and every other program that stamps a date
    /// and honours it, so that the same state gives the same bytes on any
    /// day (§13).
    pub epoch: Option<u64>,
    /// For a build held to its project's lock list (`--locked`), what the
    /// lock list pins for the image: nothing else is handed over, and a
    /// package step that wants anything else is refused before dpkg installs
    /// it ([`crate::lock`]). None for any other build.
    pub admitted: Option<&'a crate::lock::Admitted>,
    /// What a step that builds from source is given besides
    /// ([`crate::facility`]); none for a build with no such step.
    pub recipes: Option<&'a crate::facility::Recipes<'a>>,
    /// What a step that takes a pinned download is given it from
    /// ([`crate::download`]): the blob store and a fetch over HTTPS. None
    /// for a build that gives none.
    pub downloads: Option<&'a crate::download::Fetching<'a>>,
    /// Where each package handed over from the pool is noted as used: the
    /// build's, so that its root reaches its packages
    /// ([`crate::store::Cache::usage`]).
    pub usage: &'a atomos_cache::usage::Usage,
}

/// The variable a program reads the moment to stamp from, as the
/// reproducible-builds specification names it.
pub const SOURCE_DATE_EPOCH: &str = "SOURCE_DATE_EPOCH";

/// `environment` with [`SOURCE_DATE_EPOCH`] at `epoch`, where there is one
/// and the step gave none of its own.
fn stamped(
    environment: &BTreeMap<String, String>,
    epoch: Option<u64>,
) -> std::borrow::Cow<'_, BTreeMap<String, String>> {
    match epoch {
        Some(epoch) if !environment.contains_key(SOURCE_DATE_EPOCH) => {
            let mut stamped = environment.clone();
            stamped.insert(SOURCE_DATE_EPOCH.to_owned(), epoch.to_string());
            std::borrow::Cow::Owned(stamped)
        }
        _ => std::borrow::Cow::Borrowed(environment),
    }
}

/// Fetching a file given where it is and how large it is at most, whose
/// consumer reads it whole -- a pinned download, a recipe's source: its
/// bytes, or why not.
pub type Download<'a> =
    dyn Fn(&str, u64) -> Result<Vec<u8>, crate::upstream::Unfetched> + Sync + 'a;

impl std::fmt::Debug for Supplies<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Supplies")
            .field("catalogue", &self.catalogue)
            .finish_non_exhaustive()
    }
}

/// A sandbox, and what a build gives its programs in place of a network:
/// what a package step runs against, a build's steps or a test's.
pub struct Supplied<'a> {
    /// Where the programs run.
    pub sandbox: &'a dyn Sandbox,
    /// What they are given in place of a network, if anything.
    pub supplies: Option<&'a Supplies<'a>>,
}

impl Supplied<'_> {
    /// The moment its programs stamp, where the build knows one.
    fn epoch(&self) -> Option<u64> {
        self.supplies.and_then(|supplies| supplies.epoch)
    }
}

impl std::fmt::Debug for Supplied<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Supplied")
            .field("supplies", &self.supplies)
            .finish_non_exhaustive()
    }
}

/// The sandbox, and whether a step used it: a step that ran a program can
/// have written anywhere, and has to have said so. Whether the sandbox is
/// ready is asked of the real one, before any step runs.
///
/// And the build facility, for a step that builds from source: its
/// environment's programs fetched for as the image's are, but not held to
/// what the lock list pins for the image, which an environment is not.
struct Watched<'a> {
    supplied: Supplied<'a>,
    used: AtomicBool,
    environment: Option<Unadmitted<'a>>,
    /// The downloads of the step, as the plan pinned them.
    downloads: &'a [Downloading],
    /// What the step took from the archive, as it took it.
    took: Mutex<Took>,
}

/// What a step took from the archive: what its result is held to, and kept
/// under (decision 0208).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Took {
    /// The SHA-256 of each package handed to its programs.
    handed: BTreeSet<String>,
    /// The names each environment it built in was chosen from, in the order
    /// it asked.
    environments: Vec<Vec<String>>,
}

/// A sandbox an environment is built in: the image's, given what the build
/// gives its programs, but for what the lock list admits into the image.
struct Unadmitted<'a> {
    sandbox: &'a dyn Sandbox,
    supplies: Supplies<'a>,
}

impl Unadmitted<'_> {
    /// The sandbox and the supplies as one.
    fn supplied(&self) -> Supplied<'_> {
        Supplied {
            sandbox: self.sandbox,
            supplies: Some(&self.supplies),
        }
    }
}

impl Sandbox for Unadmitted<'_> {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.supplied().run(image, commands, environment)
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        self.supplied().ask(image, command, environment)
    }

    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        self.sandbox.kept_packages()
    }

    fn archives(&self) -> Option<std::path::PathBuf> {
        self.sandbox.archives()
    }

    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        self.supplied().fetch(wanted)
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.sandbox.running(with);
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(self)
    }
}

impl Packages for Unadmitted<'_> {
    fn root(&self) -> Result<Root, Refusal> {
        self.supplied().root()
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        self.supplied().resolve(held, names)
    }

    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal> {
        self.supplied().extract(image, packages)
    }
}

impl Watched<'_> {
    /// What the build gives a recipe, where it gives anything.
    fn recipes(&self) -> Result<(&Catalogue, &crate::facility::Recipes<'_>), Refusal> {
        self.supplied
            .supplies
            .and_then(|supplies| Some((supplies.catalogue, supplies.recipes?)))
            .ok_or_else(|| {
                Refusal("this build gives no step anything to build from source with".to_owned())
            })
    }
}

impl Facility for Watched<'_> {
    /// The facility's, the names noted: what the step's result is kept
    /// under beyond, once they are chosen again.
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
        self.recipes()?;
        let supplies = self.supplied.supplied()?;
        let packages = crate::facility::packages(supplies.catalogue, supplies.universe, names)?;
        self.took
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .environments
            .push(names.to_vec());
        Ok(packages)
    }

    fn holds_only(&self, environment: &Rootfs, named: &[Package]) -> Result<(), Refusal> {
        crate::facility::holds_only(environment, named)
    }

    fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
        self.recipes()?.1.source(pinned)
    }

    fn built(&self, key: &[u8; 32]) -> Option<Rootfs> {
        let (_, recipes) = self.recipes().ok()?;
        crate::facility::built(recipes.cache, key)
    }

    fn keep(&self, key: &[u8; 32], result: &Rootfs) {
        let recipes = self.recipes().into_iter();
        recipes.for_each(|(_, recipes)| crate::facility::keep(recipes.cache, key, result));
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.recipes()?.1.sign_module(module)
    }

    fn environment(&self) -> &dyn Sandbox {
        let supplied: &dyn Sandbox = &self.supplied;
        self.environment
            .as_ref()
            .map_or(supplied, |environment| environment)
    }
}

impl Downloads for Watched<'_> {
    /// The step's download `name`, as the plan pinned it, from what the
    /// build gives ([`crate::download::Fetching::bytes`]) -- or, in a test's
    /// build that gives nothing, from its sandbox, held to the pin.
    fn downloaded(&self, name: &str) -> Result<Vec<u8>, Refusal> {
        let download = self
            .downloads
            .iter()
            .find(|download| download.wanted.name == name)
            .ok_or_else(|| {
                Refusal(format!(
                    "the step downloads nothing named {name}: what a step downloads it says \
                     (`Step::downloading`), and it is given nothing else"
                ))
            })?;
        let pin = download.pin.as_ref().ok_or_else(|| {
            Refusal(format!(
                "the download {name} is pinned to no file: a build pins every download before it \
                 keys a step, and this step was planned without ({})",
                download.wanted.unresolved()
            ))
        })?;
        if let Some(fetching) = self
            .supplied
            .supplies
            .and_then(|supplies| supplies.downloads)
        {
            return fetching.bytes(pin);
        }
        // A test's build, which gives its programs nothing: the file its
        // sandbox gives, held to the pin all the same.
        let given = self
            .supplied
            .sandbox
            .downloads()
            .ok_or_else(|| {
                Refusal(format!(
                    "this build gives no step a download, and this one asks for {name}"
                ))
            })?
            .downloaded(name)?;
        crate::download::held(pin, given)
    }
}

impl Sandbox for Watched<'_> {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.used.store(true, Ordering::Relaxed);
        self.supplied.run(image, commands, environment)
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        self.used.store(true, Ordering::Relaxed);
        self.supplied.ask(image, command, environment)
    }

    /// The supplied sandbox's, each package handed over noted by the hash
    /// the index this build verified names: what the step is held to.
    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        self.supplied.fetch(wanted)?;
        if let Some(supplies) = self.supplied.supplies {
            let handed = wanted
                .iter()
                .filter_map(|one| supplies.catalogue.at(&one.path))
                .map(|entry| entry.sha256.clone());
            self.took
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .handed
                .extend(handed);
        }
        Ok(())
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.supplied.running(with);
    }

    /// Its own, where the build gave what one is made of; else the one the
    /// sandbox gives, if any -- a test's that builds nothing.
    fn facility(&self) -> Option<&dyn Facility> {
        match self.recipes() {
            Ok(_) => Some(self),
            Err(_) => self.supplied.facility(),
        }
    }
    fn packages(&self) -> Option<&dyn Packages> {
        self.supplied.packages()
    }

    /// Its own: the step's downloads, as the plan pinned them.
    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(self)
    }
}

impl Sandbox for Supplied<'_> {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.sandbox
            .run(image, commands, &stamped(environment, self.epoch()))
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        self.sandbox
            .ask(image, command, &stamped(environment, self.epoch()))
    }

    /// The sandbox's own, which holds the pool [`Supplied::fetch`] keeps
    /// what it fetches in.
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        self.sandbox.kept_packages()
    }

    /// The sandbox's own, where [`Supplied::fetch`] hands over what the
    /// programs install from.
    fn archives(&self) -> Option<std::path::PathBuf> {
        self.sandbox.archives()
    }

    /// Each file the programs want, handed over where they look for it: only
    /// a file an index this build verified names, by its address, taken from
    /// the pool where it is there and fetched into it where it is not -- all
    /// of them at once -- and held to the hash that index names, before dpkg
    /// sees it ([`crate::pool`]). A build that read no index fetches as the
    /// sandbox does where its own extractor chose the files
    /// ([`Self::packages`]), and refuses where none did.
    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        if wanted.is_empty() {
            return Ok(());
        }
        let refused = |why: String| Refusal(why);
        let Some(supplies) = self.supplies else {
            // A sandbox whose own extractor chose the files fetches them as
            // it chose them; with none, nothing here chose them.
            if self.sandbox.packages().is_some() {
                return self.sandbox.fetch(wanted);
            }
            return Err(refused(
                "the programs want packages, and this build read no index of the archive to \
                 fetch them from: they reach no network themselves (§15.5)"
                    .to_owned(),
            ));
        };
        let (Some(kept), Some(archives)) = (self.sandbox.kept_packages(), self.sandbox.archives())
        else {
            return Err(refused(
                "this sandbox keeps no packages to fetch into".to_owned(),
            ));
        };
        // The step's share of the build's lock list, as the resolver chose
        // it: each file by the hash the verified index gives it.
        let packages = wanted
            .iter()
            .map(|one| {
                let path = &one.path;
                let entry = supplies.catalogue.at(path).ok_or_else(|| {
                    refused(format!(
                        "the programs want {path}, which no index this build verified names"
                    ))
                })?;
                if let Some(admitted) = supplies.admitted
                    && !admitted.sha256.contains(&entry.sha256)
                {
                    return Err(refused(format!(
                        "not as locked: the programs want {path}, which the lock list does not pin \
                         for {}: a build held to it installs nothing else. `atomos build` \
                         without --locked adds it to the lock list",
                        admitted.image
                    )));
                }
                Ok(crate::pool::Package {
                    path: path.clone(),
                    file: one.file.clone(),
                    sha256: entry.sha256.clone(),
                    size: one.size,
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        std::fs::create_dir_all(&archives).map_err(|error| {
            refused(format!(
                "{}: {}",
                archives.display(),
                atomos_journal::said(&error)
            ))
        })?;
        let started = std::time::Instant::now();
        let handed = crate::pool::Pool::at(kept.join(crate::pool::DIRECTORY))
            .hand_over(&packages, supplies.fetch, &archives)
            .map_err(|error| refused(atomos_journal::said(&error)))?;
        for package in &packages {
            supplies.usage.note(
                crate::store::POOL,
                &format!("{}{}", package.sha256, crate::pool::ENDING),
            );
        }
        let (fetched, bytes, pooled, took) =
            (handed.fetched, handed.bytes, handed.kept, started.elapsed());
        tracing::debug!("packages: {fetched} fetched, {bytes} bytes; {pooled} pooled; {took:.1?}");
        Ok(())
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.sandbox.running(with);
    }

    fn facility(&self) -> Option<&dyn Facility> {
        self.sandbox.facility()
    }

    /// Its own, where the build verified an index to choose from; else the
    /// sandbox's, if any.
    fn packages(&self) -> Option<&dyn Packages> {
        match self.supplies {
            Some(_) => Some(self),
            None => self.sandbox.packages(),
        }
    }
}

impl Supplied<'_> {
    /// What the build supplies, for an extractor that needs it.
    fn supplied(&self) -> Result<&Supplies<'_>, Refusal> {
        self.supplies.ok_or_else(|| {
            Refusal("this build verified no index to choose packages from".to_owned())
        })
    }
}

impl Packages for Supplied<'_> {
    fn root(&self) -> Result<Root, Refusal> {
        crate::resolve::root(self.supplied()?.universe)
            .map_err(|error| Refusal(atomos_journal::said(&error)))
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        let held = crate::resolve::Held::of(held);
        crate::resolve::install(self.supplied()?.universe, &held, names)
            .map_err(|error| Refusal(atomos_journal::said(&error)))
    }

    /// Each package read from where [`Supplied::fetch`] handed it over and
    /// held to its SHA-256 again -- the file is the build's own copy, which
    /// nothing else writes, but what is laid without dpkg is checked where
    /// it is read -- then laid ([`crate::bootstrap::extract`]).
    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal> {
        let supplies = self.supplied()?;
        let archives = self
            .sandbox
            .archives()
            .ok_or_else(|| Refusal("this sandbox hands over no packages".to_owned()))?;
        let read = packages
            .iter()
            .map(|chosen| {
                let path = archives.join(&chosen.file.file);
                let bytes = std::fs::read(&path).map_err(|error| {
                    Refusal(format!(
                        "{}: {}",
                        path.display(),
                        atomos_journal::said(&error)
                    ))
                })?;
                let entry = supplies
                    .catalogue
                    .entry(&chosen.name, &chosen.version, &chosen.architecture)
                    .ok_or_else(|| {
                        Refusal(format!(
                            "{} {}: no index this build verified names it",
                            chosen.name, chosen.version
                        ))
                    })?;
                if crate::manifest::digest(&bytes) != entry.sha256 {
                    return Err(Refusal(format!(
                        "{}: not the package the index names, by its SHA-256",
                        path.display()
                    )));
                }
                Ok((chosen.file.file.clone(), bytes))
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        crate::bootstrap::extract(image, &read)
            .map_err(|error| Refusal(atomos_journal::said(&error)))
    }
}

/// The result in `image` of a step of `module` kept in `cache` under
/// `stored` ([`stored_at`]) -- for one that builds from source, beyond it
/// under the environments it built in, as `supplies`' indexes choose them,
/// and what it `took` of them noted -- or why it is not: none where it was
/// not to be kept, nor from a step that was `unplanned` on.
fn kept(
    cache: &Cache,
    (stored, unplanned): (Option<crate::keys::Key>, Option<&str>),
    (module, supplies, took): (
        &dyn atomos_modulekit::module::Module,
        Option<&Supplies<'_>>,
        &Took,
    ),
    (image, changes, references): (
        &Rootfs,
        (&BTreeSet<String>, &BTreeSet<String>),
        &BTreeSet<atomos_cache::usage::Reference>,
    ),
) -> Result<(), crate::store::Error> {
    if let Some(why) = unplanned {
        return Err(crate::store::Error::Unplanned {
            why: why.to_owned(),
        });
    }
    let stored = stored.ok_or(crate::store::Error::Unstated)?;
    if !module.builds_from_source() {
        return cache.keep(&stored, image, changes, references);
    }
    let address = supplies
        .and_then(|supplies| built_in(stored, &took.environments, supplies))
        .ok_or_else(|| crate::store::Error::Unplanned {
            why: "the environments it built in cannot be chosen again".to_owned(),
        })?;
    cache.keep(&address, image, changes, references)?;
    cache.remember_environments(&stored, &took.environments)
}

/// Why the step at `position`, handed the packages `handed`, is not kept
/// under the packages it was `chosen` to install: none where each it was
/// handed is one of those, or it is kept under no choice. One chosen and
/// not handed -- a step that asks for fewer than it declares, as the
/// hardware it runs for says -- only keys it finer than it needs.
fn unchosen(
    chosen: Option<&BTreeSet<String>>,
    handed: &BTreeSet<String>,
    position: usize,
) -> Option<String> {
    let unchosen = handed.difference(chosen?).count();
    (unchosen > 0).then(|| {
        format!("step {position} was handed {unchosen} package(s) it was not chosen to install")
    })
}

/// What a step did, against what it declared (Q-106).
///
/// The order was worked out from the declaration, so a step that went outside
/// it ran in an order nothing checked. A step that ran a program writes
/// anywhere and says so; what the program read is declared and cannot be
/// watched. A step that ran none is held to every path it wrote -- what it
/// declared, and the directories on the way there that the image did not
/// have; one it had and the step changed is one the step writes -- and to
/// every path it read before writing it: a step whose result depends on what
/// was there is a step that has to come after whoever put it there.
fn as_declared(
    step: &Step,
    module: &'static str,
    (changed, new_directories): (&BTreeSet<String>, &BTreeSet<String>),
    looked: &Looked,
    ran_a_program: bool,
) -> Result<(), Error> {
    let undeclared = |did: String| Error::Undeclared {
        module,
        did,
        declared: step.declared.clone().map(Box::new),
    };
    let (reads, writes) = (step.read_set(), step.write_set());
    match (ran_a_program, writes == &Places::Everything) {
        (true, true) => return Ok(()),
        (true, false) => {
            return Err(undeclared(
                "ran a program in the sandbox, which can write anywhere, and its step declares \
                 less"
                    .to_owned(),
            ));
        }
        (false, true) => {
            return Err(undeclared(
                "ran no program, and its step does not say what it writes -- which a step that \
                 runs none can"
                    .to_owned(),
            ));
        }
        (false, false) => {}
    }
    let declared = |path: &String| {
        writes.holds(path) || (new_directories.contains(path) && writes.covers(path))
    };
    if let Some(path) = changed.iter().find(|path| !declared(path)) {
        return Err(undeclared(format!(
            "wrote /{path}, which its step does not declare"
        )));
    }
    if looked.everything && reads != &Places::Everything {
        return Err(undeclared(
            "read the whole image, and its step declares less".to_owned(),
        ));
    }
    if let Some(path) = looked.paths.iter().find(|path| !reads.holds(path)) {
        return Err(undeclared(format!(
            "read /{path}, which its step does not declare"
        )));
    }
    Ok(())
}

/// Who wrote what, so that the module which runs somebody else's software can
/// tell when a package took one of our files (§12) -- nothing yet, and the
/// paths a module says it expects to lose, collected from the modules
/// themselves because that is where the reason for each one is written.
fn who_writes_what(registry: &Registry) -> Written {
    Written::expecting(registry.ordered().flat_map(|module| {
        module
            .replaceable()
            .iter()
            .map(|path| ((*path).to_owned(), module.id()))
    }))
}

/// Run one step's module against the image, and hold the step to every rule
/// once it has: what it changed, and what its module wrote itself.
fn ran(
    implementation: &dyn atomos_modulekit::module::Module,
    planned: &Planned,
    (position, total): (usize, usize),
    image: &mut Rootfs,
    sources: &Sources,
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    written: &Written,
) -> Result<(BTreeSet<String>, BTreeSet<String>, Took), Error> {
    let Planned { step, module, .. } = planned;
    // What was read before the step is nobody's step's.
    image.take_looked_at();
    let watched = Watched {
        supplied: Supplied { sandbox, supplies },
        used: AtomicBool::new(false),
        environment: supplies.map(|supplies| Unadmitted {
            sandbox,
            supplies: Supplies {
                admitted: None,
                ..*supplies
            },
        }),
        downloads: &step.downloads,
        took: Mutex::default(),
    };
    let mut build = Build {
        image,
        sources,
        sandbox: &watched,
        written,
    };
    implementation
        .run(step, &mut build)
        .map_err(|source| Error::Step {
            position,
            total,
            summary: step.summary.clone(),
            declared: step.declared.clone().map(Box::new),
            source,
        })?;
    let (changed, by_module) = held_to_the_rules(
        step,
        module,
        image,
        written,
        watched.used.load(Ordering::Relaxed),
    )?;
    let took = watched
        .took
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    Ok((changed, by_module, took))
}

/// What a step that ran changed -- all of it, and what its module wrote itself
/// -- once the step is held to every rule a step is: no package's unit written
/// over (§12a), one writer per file (§11c), and what it declared it touches
/// (Q-106).
///
/// What the module wrote itself is asked before the changes are taken, because
/// taking them clears it. Not what came back from the sandbox: a package
/// writing its own units is not a module writing into the packages' place, and
/// a package's file is no module's to guard -- but a module that also ran the
/// sandbox wrote its own files as well, and those are checked and recorded as
/// any other module's.
fn held_to_the_rules(
    step: &Step,
    module: &'static str,
    image: &mut Rootfs,
    written: &Written,
    ran_a_program: bool,
) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let looked = image.take_looked_at();
    let by_module = image.by_modules().clone();
    let new_directories = image.new_directories().clone();
    let changed = image.take_changes();
    if let Some(path) = a_packaged_unit(&by_module) {
        return Err(Error::PackagedUnit {
            module,
            path,
            declared: step.declared.clone().map(Box::new),
        });
    }
    one_writer(step, module, &by_module, image, written)?;
    as_declared(
        step,
        module,
        (&changed, &new_directories),
        &looked,
        ran_a_program,
    )?;
    Ok((changed, by_module))
}

/// One place per thing (§11c): a file another module wrote is that module's,
/// and writing over it — or taking it away — decides silently which of the
/// two the machine gets, by the order the steps happen to run in. A directory
/// two modules write into is not that: it is where both of them put things.
fn one_writer(
    step: &Step,
    module: &'static str,
    changed: &BTreeSet<String>,
    image: &Rootfs,
    written: &Written,
) -> Result<(), Error> {
    for path in changed {
        let Some(first) = written.guards(path) else {
            continue;
        };
        // The one exception, and it is the configuration's to make: a step
        // that says it takes this file over (Q-099).
        if first == module
            || step
                .takes_over
                .iter()
                .any(|taken| taken.trim_start_matches('/') == path)
        {
            continue;
        }
        // A directory is not among what a module is recorded writing unless
        // it made one where none was -- writing into one, or making one that
        // is there, records nothing -- so one here is a guarded path turned
        // into a directory: written over like any other.
        match image.entries().get(path) {
            Some(_) => {
                return Err(Error::Overwrites {
                    module,
                    path: path.to_owned(),
                    first,
                    declared: step.declared.clone().map(Box::new),
                });
            }
            None => {
                return Err(Error::Removes {
                    module,
                    path: path.to_owned(),
                    first,
                    declared: step.declared.clone().map(Box::new),
                });
            }
        }
    }
    Ok(())
}

/// What signs the result of a step of `module`: none for a module that signs
/// nothing; for one that does, the db certificate's digest, so that a result
/// is never served to a build that signs with another key.
fn signed_by(
    module: &dyn atomos_modulekit::module::Module,
    supplies: Option<&Supplies<'_>>,
) -> Option<[u8; 32]> {
    supplies
        .and_then(|supplies| supplies.recipes)
        .filter(|_| module.signs_kernel_modules())
        .map(crate::facility::Recipes::signed_by)
}

/// Where the result of a step of `module` under `key` is kept, if anywhere:
/// past the packages, under what it and the steps before it install as
/// well (decision 0208); for a step that signs what it installs, under the
/// key that signed it too -- a result signed with one key is never served
/// to a build with another. A step that builds from source is kept beyond
/// this under the environments it built in ([`built_in`]).
fn stored_at(
    cache: &Cache,
    key: &crate::keys::Key,
    past_packages: bool,
    module: &dyn atomos_modulekit::module::Module,
    supplies: Option<&Supplies<'_>>,
) -> Option<crate::keys::Key> {
    cache
        .stored_under(key, past_packages)
        .map(|stored| match signed_by(module, supplies) {
            Some(signer) => stored.beyond(&signer),
            None => stored,
        })
}

/// Where the result of a step of `module` kept under `stored` ([`stored_at`])
/// is served from: there, for a step that builds from nothing; for one that
/// builds from source, beyond it under the environments it built in, as the
/// facility chooses their packages from this build's indexes -- a result
/// built with a compiler that has had an update since is never served.
fn served_at(
    cache: &Cache,
    stored: crate::keys::Key,
    module: &dyn atomos_modulekit::module::Module,
    supplies: Option<&Supplies<'_>>,
) -> Option<crate::keys::Key> {
    if !module.builds_from_source() {
        return Some(stored);
    }
    built_in(stored, &cache.environments(&stored)?, supplies?)
}

/// `stored`, beyond the environments chosen from `environments`' names, as
/// the facility chooses their packages from `supplies`' indexes: none where
/// one cannot be chosen.
fn built_in(
    stored: crate::keys::Key,
    environments: &[Vec<String>],
    supplies: &Supplies<'_>,
) -> Option<crate::keys::Key> {
    let lines = environments
        .iter()
        .map(|names| {
            crate::facility::packages(supplies.catalogue, supplies.universe, names)
                .ok()
                .map(|packages| packages.iter().map(Package::line).collect::<Vec<_>>())
        })
        .collect::<Option<Vec<_>>>()?;
    Some(stored.beyond(&crate::installed::environments(
        lines.iter().map(Vec::as_slice),
    )))
}

/// The first step of `plan` that will run rather than come from `cache`,
/// as [`watched`] decides it: the first whose result is not kept -- every
/// step after it runs too, built on what it did. The plan's length where
/// every one is kept.
#[must_use]
pub fn first_to_run(
    plan: &Plan,
    registry: &Registry,
    cache: &Cache,
    supplies: Option<&Supplies<'_>>,
) -> usize {
    let mut past_packages = false;
    plan.steps
        .iter()
        .position(|planned| {
            past_packages |= planned.installs;
            let Some(implementation) = registry.get(planned.module) else {
                return true;
            };
            !stored_at(cache, &planned.key, past_packages, implementation, supplies)
                .and_then(|stored| served_at(cache, stored, implementation, supplies))
                .is_some_and(|served| cache.holds(&served))
        })
        .unwrap_or(plan.steps.len())
}

/// Run every step of a plan.
///
/// # Errors
///
/// [`Error`], naming which step of how many failed. A build that says only
/// "failed" leaves a person counting steps by hand.
pub fn run(
    plan: &Plan,
    registry: &Registry,
    image: &mut Rootfs,
    sources: &Sources,
    sandbox: &dyn Sandbox,
    cache: &Cache,
) -> Result<Report, Error> {
    watched(
        plan,
        registry,
        image,
        sources,
        (sandbox, None),
        cache,
        &Silent,
    )
}

/// Run every step of a plan, saying to `progress` as each begins and ends: by
/// its place in the plan, counting from nought.
///
/// # Errors
///
/// As [`run`].
pub fn watched(
    plan: &Plan,
    registry: &Registry,
    image: &mut Rootfs,
    sources: &Sources,
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    cache: &Cache,
    progress: &dyn Progress,
) -> Result<Report, Error> {
    let total = plan.len();
    let mut report = Report::default();

    let mut written = who_writes_what(registry);

    // What was in the image before the first step is nobody's work: a step's
    // changes start here.
    image.take_changes();

    // From the first step that installs packages on, a result depends on the
    // archive as well as on its key: everything after it is built on whatever
    // that step installed (Q-082).
    let mut past_packages = false;
    // Whether a step that installs packages has run rather than come from the
    // cache -- its result was gone, or could not be kept. From then on nothing
    // comes from the cache: a result is what a step changed on the tree it ran
    // on, and a package step that ran again ran against the archive as it is
    // now, so the tree after it is not the one the later results were made on.
    let mut installed_afresh = false;
    // Why no result is kept from a step on, once one was handed other
    // packages than it was chosen to install: its key, and every later
    // step's, names a tree it was not built on (decision 0208).
    let mut unplanned: Option<String> = None;
    for (index, planned) in plan.steps.iter().enumerate() {
        let position = index + 1;
        progress.began(index);
        let Planned {
            step,
            module,
            key,
            installs,
        } = planned;
        past_packages |= *installs;

        let Some(implementation) = registry.get(module) else {
            return Err(Error::Unknown {
                position,
                total,
                module,
            });
        };
        let stored = stored_at(cache, key, past_packages, implementation, supplies);
        let served = stored.and_then(|stored| served_at(cache, stored, implementation, supplies));

        // Asked before the module is, because a step whose result is known is
        // a step whose module is never called at all.
        let restored = match &served {
            Some(served) if !installed_afresh => {
                cache
                    .restore(served, image)
                    .map_err(|stopped| Error::Restore {
                        position,
                        total,
                        summary: step.summary.clone(),
                        declared: step.declared.clone().map(Box::new),
                        stopped,
                    })?
            }
            _ => None,
        };
        if let Some(by_module) = restored {
            // Recorded as the step would have recorded it, so that whether a
            // second writer is refused does not depend on what was in the
            // cache: the layer marks which of its paths the module wrote
            // itself, whether or not the step also ran the sandbox.
            one_writer(step, module, &by_module, image, &written)?;
            written.wrote(module, &by_module);
            report.wrote.push(by_module);
            report.noted(image);
            let summary = &step.summary;
            tracing::info!("step {position} of {total}, {summary:?}: from the cache");
            tracing::debug!("step {position}: {key}");
            report.reused.push(step.summary.clone());
            report.from_cache.push(true);
            progress.ended(index, Ended::FromTheCache);
            continue;
        }

        report.missed.push(if !cache.serves() {
            Miss::Unasked
        } else if installed_afresh {
            Miss::AfterPackages
        } else if stored.is_none() {
            Miss::ArchiveUnknown
        } else {
            Miss::Absent
        });
        let started = std::time::Instant::now();
        // What the step uses while it runs is what its result is made of:
        // kept beside it, so that it stays as long as the result does.
        let scope = cache.scope();
        let (changed, by_module, took) = ran(
            implementation,
            planned,
            (position, total),
            image,
            sources,
            (sandbox, supplies),
            &written,
        )?;
        let references = scope.ended();
        installed_afresh |= *installs;
        written.wrote(module, &by_module);
        unplanned = unplanned.or_else(|| unchosen(cache.chosen_for(key), &took.handed, position));
        let kept = kept(
            cache,
            (stored, unplanned.as_deref()),
            (implementation, supplies, &took),
            (image, (&changed, &by_module), &references),
        );
        // Kept with the step's layer first, so that a step from the cache
        // notes them again.
        report.noted(image);
        // Worked out whether anybody listens: each is a line of its own, and
        // the log reads them only when it is asked to.
        let (summary, took, paths) = (&step.summary, started.elapsed(), changed.len());
        let kept_or_not = if kept.is_ok() { "kept" } else { "not kept" };
        tracing::info!("step {position} of {total}, {summary:?}: ran in {took:.1?}");
        tracing::debug!("step {position}: {key}, {paths} path(s) changed, {kept_or_not}");
        // Not a warning in the log as well: the command says it once, last,
        // where it says the result's other warnings.
        if let Err(error) = kept {
            report.unstored.push(Unstored {
                summary: step.summary.clone(),
                why: error.to_string(),
            });
        }
        report.ran.push(step.summary.clone());
        report.from_cache.push(false);
        report.wrote.push(by_module);
        progress.ended(index, Ended::Ran);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    //! What a build gives its steps' programs in place of a network (§15.5).

    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Refusal, Sandbox, Wanted};

    use super::{SOURCE_DATE_EPOCH, Supplied, Supplies, Watched};
    use crate::index::Catalogue;
    use crate::manifest::digest;

    /// A sandbox that answers every question with the question, and keeps
    /// the programs it was asked to run.
    #[derive(Default)]
    struct Answering {
        ran: Mutex<Vec<Vec<String>>>,
        given: Mutex<Vec<BTreeMap<String, String>>>,
    }

    impl Sandbox for Answering {
        fn run(
            &self,
            _: &mut Rootfs,
            commands: &[Vec<String>],
            environment: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            self.ran
                .lock()
                .expect("held by nobody")
                .extend(commands.iter().cloned());
            self.given
                .lock()
                .expect("held by nobody")
                .push(environment.clone());
            Ok(())
        }
        fn ask(
            &self,
            _: &mut Rootfs,
            command: &[String],
            environment: &BTreeMap<String, String>,
        ) -> Result<Vec<u8>, Refusal> {
            self.given
                .lock()
                .expect("held by nobody")
                .push(environment.clone());
            Ok(format!("asked {}", command.join(" ")).into_bytes())
        }
        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            with(&[41, 42]);
        }
    }

    #[test]
    fn every_program_is_given_the_archive_s_moment_unless_its_step_gives_one() {
        // Q-277: the newest date of the release files, as SOURCE_DATE_EPOCH,
        // to every program run and every one asked -- and a step's own
        // value stands.
        let answering = Answering::default();
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
        let catalogue = catalogue();
        let dated = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: Some(1_796_774_400),
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        let supplied = Supplied {
            sandbox: &answering,
            supplies: Some(&dated),
        };
        let mut image = Rootfs::new();
        let own = BTreeMap::from([("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned())]);
        supplied
            .run(&mut image, &[vec!["useradd".to_owned()]], &own)
            .expect("ran");
        supplied
            .ask(&mut image, &["date".to_owned()], &BTreeMap::new())
            .expect("asked");
        let its = BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "0".to_owned())]);
        supplied
            .run(&mut image, &[vec!["touch".to_owned()]], &its)
            .expect("ran");
        Supplied {
            sandbox: &answering,
            supplies: None,
        }
        .run(&mut image, &[vec!["true".to_owned()]], &BTreeMap::new())
        .expect("ran");
        let given = answering.given.lock().expect("held by nobody");
        assert_eq!(
            given.as_slice(),
            [
                BTreeMap::from([
                    ("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned()),
                    (SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned()),
                ]),
                BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())]),
                its.clone(),
                BTreeMap::new(),
            ]
        );
    }

    #[test]
    fn a_step_s_programs_and_questions_reach_the_sandbox_and_mark_the_step() {
        // A step that ran a program or asked one can have written anywhere,
        // and is held to having said so: both mark it, and both reach the
        // sandbox as they were given -- the answer back as it was said.
        let answering = Answering::default();
        let watched = || Watched {
            supplied: Supplied {
                sandbox: &answering,
                supplies: None,
            },
            used: AtomicBool::new(false),
            environment: None,
            downloads: &[],
            took: Mutex::default(),
        };
        let mut image = Rootfs::new();
        let asking = watched();
        let asked = ["dpkg".to_owned(), "--print-architecture".to_owned()];
        assert_eq!(
            asking
                .ask(&mut image, &asked, &BTreeMap::new())
                .expect("answered"),
            b"asked dpkg --print-architecture"
        );
        assert!(asking.used.load(Ordering::Relaxed));
        let running = watched();
        running
            .run(&mut image, &[vec!["true".to_owned()]], &BTreeMap::new())
            .expect("ran");
        assert!(running.used.load(Ordering::Relaxed));
        assert_eq!(
            answering.ran.lock().expect("held by nobody").as_slice(),
            [vec!["true".to_owned()]]
        );
        // What the programs want fetched is the build's to fetch, and this
        // one read no index: refused, and nothing ran for it.
        let fetching = watched();
        assert!(
            fetching
                .fetch(&[wanted()])
                .expect_err("refused")
                .to_string()
                .contains("reach no network themselves")
        );
        assert!(!fetching.used.load(Ordering::Relaxed));
        // What the watchdog ends at a step's limit is the sandbox's own runs,
        // through every wrapper (decision 0051): not the default of none,
        // which would let a step run on past its limit.
        let mut handed = Vec::new();
        watched().running(&mut |helpers| handed.extend_from_slice(helpers));
        assert_eq!(handed, [41, 42]);
    }

    /// A sandbox that runs nothing and keeps its packages in a directory,
    /// its archives beside its pool.
    struct Keeping(std::path::PathBuf);

    impl Sandbox for Keeping {
        fn run(
            &self,
            _: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            Ok(())
        }
        fn kept_packages(&self) -> Option<std::path::PathBuf> {
            Some(self.0.clone())
        }
        fn archives(&self) -> Option<std::path::PathBuf> {
            Some(self.0.join("archives"))
        }
    }

    /// A sandbox that keeps packages and has no archives to hand them over
    /// in.
    struct Archiveless(std::path::PathBuf);

    impl Sandbox for Archiveless {
        fn run(
            &self,
            _: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            Ok(())
        }
        fn kept_packages(&self) -> Option<std::path::PathBuf> {
            Some(self.0.clone())
        }
    }

    const DEB: &[u8] = b"a package";

    fn directory(name: &str) -> tempfile::TempDir {
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-fetch-{name}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path();
        std::fs::create_dir_all(path.join("archives")).expect("a directory");
        temporary
    }

    fn catalogue() -> Catalogue {
        Catalogue::of(
            &format!(
                "libc6\t2.41-12+deb13u4\tamd64\t{}\tpool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb\t0\t0\t\t\t\tno\t\t\t\t\n",
                digest(DEB)
            ),
            "debian",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table")
    }

    fn wanted() -> Wanted {
        Wanted {
            path: "debian/pool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb".to_owned(),
            file: "libc6_2.41-12+deb13u4_amd64.deb".to_owned(),
            size: DEB.len() as u64,
        }
    }

    #[test]
    fn a_file_a_verified_index_names_is_fetched_for_the_programs_once() {
        let temporary = directory("once");
        let at = temporary.path();
        let catalogue = catalogue();
        let asked = Mutex::new(Vec::new());
        let fetch = |url: &str, most: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            asked
                .lock()
                .expect("held by nobody")
                .push((url.to_owned(), most));
            Ok(DEB.to_vec())
        };
        let usage = atomos_cache::usage::Usage::new();
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &usage,
        };
        let keeping = Keeping(at.to_path_buf());
        let watched = Supplied {
            sandbox: &keeping,
            supplies: Some(&supplies),
        };
        // Where the sandbox keeps them, whose pool they are fetched to, and
        // its archives, where they are handed over.
        assert_eq!(watched.kept_packages(), Some(at.to_path_buf()));
        assert_eq!(watched.archives(), Some(at.join("archives")));
        watched.fetch(&[wanted()]).expect("fetched");
        assert_eq!(
            std::fs::read(at.join("archives/libc6_2.41-12+deb13u4_amd64.deb")).expect("there"),
            DEB
        );
        assert_eq!(
            std::fs::read(at.join(format!("pool/{}.deb", digest(DEB)))).expect("kept"),
            DEB
        );
        // By the path the index names, `+` and all -- the build's fetcher
        // places it ([`crate::recorded::Taken`]) -- and no larger than
        // the programs said.
        assert_eq!(
            asked.lock().expect("held by nobody").as_slice(),
            [(
                "debian/pool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb".to_owned(),
                DEB.len() as u64
            )]
        );
        // There already, with the bytes named: not fetched again.
        watched.fetch(&[wanted()]).expect("fetched");
        assert_eq!(asked.lock().expect("held by nobody").len(), 1);
        // Noted as the build's, by its name in the pool, each time.
        assert_eq!(
            usage.used(),
            [atomos_cache::usage::Reference::new(
                crate::store::POOL,
                &format!("{}.deb", digest(DEB))
            )]
            .into_iter()
            .collect()
        );
        // What it holds, for whoever looks at it in a log: the catalogue.
        assert!(format!("{watched:?}").contains("catalogue"), "{watched:?}");
    }

    #[test]
    fn a_build_held_to_its_lock_list_hands_over_nothing_it_does_not_pin() {
        let temporary = directory("locked");
        let at = temporary.path();
        let catalogue = catalogue();
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
        let keeping = Keeping(at.to_path_buf());
        let handed = |sha256: String| {
            let admitted = crate::lock::Admitted {
                image: "gw".to_owned(),
                sha256: std::collections::BTreeSet::from([sha256]),
            };
            let supplies = Supplies {
                catalogue: &catalogue,
                universe: &crate::resolve::Universe::of(&catalogue),
                fetch: &fetch,
                epoch: None,
                admitted: Some(&admitted),
                recipes: None,
                downloads: None,
                usage: &atomos_cache::usage::Usage::new(),
            };
            Supplied {
                sandbox: &keeping,
                supplies: Some(&supplies),
            }
            .fetch(&[wanted()])
            .map_err(|refused| atomos_journal::said(&refused))
        };
        let handed_over = at.join("archives/libc6_2.41-12+deb13u4_amd64.deb");
        // Another package pinned for the image, and not this one: refused
        // before anything is fetched or handed over.
        let why = handed("0".repeat(64)).expect_err("refused");
        assert!(
            why.contains("not as locked: the programs want ")
                && why.contains("which the lock list does not pin for gw"),
            "{why}"
        );
        assert!(!handed_over.exists(), "nothing handed over");
        // This one pinned: handed over as to any build.
        handed(digest(DEB)).expect("handed over");
        assert_eq!(std::fs::read(&handed_over).expect("there"), DEB);
    }

    #[test]
    fn nothing_but_the_file_a_verified_index_names_is_handed_to_the_programs() {
        let temporary = directory("refused");
        let at = temporary.path();
        let catalogue = catalogue();
        let keeping = Keeping(at.to_path_buf());
        let refused = |fetched: &'static [u8], wanted: Wanted| {
            let fetch = move |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
                Ok(fetched.to_vec())
            };
            let supplies = Supplies {
                catalogue: &catalogue,
                universe: &crate::resolve::Universe::of(&catalogue),
                fetch: &fetch,
                epoch: None,
                admitted: None,
                recipes: None,
                downloads: None,
                usage: &atomos_cache::usage::Usage::new(),
            };
            Supplied {
                sandbox: &keeping,
                supplies: Some(&supplies),
            }
            .fetch(&[wanted])
            .expect_err("refused")
            .to_string()
        };
        // Other bytes than the index names, as many or more of them; or
        // the bytes it names, and apt asking for a size they are not.
        for (fetched, size) in [
            (&b"something else"[..], DEB.len()),
            (&b"a packagf"[..], DEB.len()),
            (DEB, DEB.len() + 1),
        ] {
            assert!(
                refused(
                    fetched,
                    Wanted {
                        size: size as u64,
                        ..wanted()
                    }
                )
                .contains("is not the file the index"),
                "{fetched:?} as {size} bytes"
            );
        }
        // A file no index this build verified names.
        let elsewhere = Wanted {
            path: "elsewhere/evil.deb".to_owned(),
            ..wanted()
        };
        assert!(
            refused(DEB, elsewhere).contains("which no index this build verified names"),
            "another path"
        );
        assert!(
            !at.join("archives/libc6_2.41-12+deb13u4_amd64.deb").exists(),
            "nothing written"
        );
        assert!(
            !at.join(format!("pool/{}.deb", digest(DEB))).exists(),
            "nothing kept"
        );

        // A build that read no index fetches nothing, and wanting nothing
        // needs nothing.
        let unsupplied = Supplied {
            sandbox: &keeping,
            supplies: None,
        };
        assert!(unsupplied.fetch(&[]).is_ok());
        assert!(
            unsupplied
                .fetch(&[wanted()])
                .expect_err("refused")
                .to_string()
                .contains("reach no network themselves")
        );
    }

    #[test]
    fn a_fetch_with_nowhere_to_put_the_file_is_refused_and_says_why() {
        use std::os::unix::fs::PermissionsExt;
        let catalogue = catalogue();
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        let refused = |sandbox: &dyn Sandbox, wanted: Wanted| {
            Supplied {
                sandbox,
                supplies: Some(&supplies),
            }
            .fetch(&[wanted])
            .expect_err("refused")
            .to_string()
        };
        // A sandbox that keeps no packages has nowhere to fetch them to.
        let said = refused(&Answering::default(), wanted());
        assert!(said.contains("keeps no packages to fetch into"), "{said}");
        // Nor has one that has no archives to hand them over in.
        let temporary = directory("nowhere");
        let at = temporary.path();
        let said = refused(&Archiveless(at.to_path_buf()), wanted());
        assert!(said.contains("keeps no packages to fetch into"), "{said}");
        // Where the packages would go is a file.
        std::fs::remove_dir(at.join("archives")).expect("emptied");
        std::fs::write(at.join("archives"), b"").expect("a file in its place");
        let said = refused(&Keeping(at.to_path_buf()), wanted());
        assert!(said.contains("archives: "), "{said}");
        std::fs::remove_file(at.join("archives")).expect("taken away");
        std::fs::create_dir(at.join("archives")).expect("a directory again");
        // A directory nothing may be written into: the file it would have
        // been is named.
        let archives = at.join("archives");
        std::fs::set_permissions(&archives, std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let said = refused(&Keeping(at.to_path_buf()), wanted());
        std::fs::set_permissions(&archives, std::fs::Permissions::from_mode(0o700))
            .expect("open again");
        assert!(said.contains("libc6_2.41-12+deb13u4_amd64.deb: "), "{said}");
    }

    #[test]
    fn the_extractor_lays_only_the_file_the_index_names_where_it_was_handed_over() {
        use atomos_modulekit::packages::{Chosen, Packages};

        let temporary = directory("laid");
        let at = temporary.path();
        let catalogue = catalogue();
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        let libc6 = Chosen {
            name: "libc6".to_owned(),
            version: "2.41-12+deb13u4".to_owned(),
            architecture: "amd64".to_owned(),
            file: wanted(),
        };
        let said =
            |refused: Result<Vec<String>, Refusal>| refused.expect_err("refused").to_string();
        let keeping = Keeping(at.to_path_buf());
        let laying = Supplied {
            sandbox: &keeping,
            supplies: Some(&supplies),
        };
        let handed_over = at.join("archives").join(&libc6.file.file);

        // Not handed over: the path it was looked for at.
        let not_there = said(laying.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
        assert!(not_there.contains(&libc6.file.file), "{not_there}");
        // Handed over, and not the bytes the index names.
        std::fs::write(&handed_over, b"something else").expect("written");
        let other = said(laying.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
        assert!(
            other.contains("not the package the index names, by its SHA-256"),
            "{other}"
        );
        // The bytes it names -- which are no package -- said by the reader.
        std::fs::write(&handed_over, DEB).expect("written");
        let unread = said(laying.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
        assert!(unread.contains(&libc6.file.file), "{unread}");
        // A package no index this build verified names.
        let unnamed = Chosen {
            version: "9".to_owned(),
            ..libc6.clone()
        };
        let unnamed = said(laying.extract(&mut Rootfs::new(), &[unnamed]));
        assert!(
            unnamed.contains("libc6 9: no index this build verified names it"),
            "{unnamed}"
        );
        // A name the resolver does not know.
        let unknown = laying
            .resolve(&Rootfs::new(), &["emacs".to_owned()])
            .expect_err("refused");
        assert!(
            unknown.to_string().contains("emacs"),
            "{}",
            atomos_journal::said(&unknown)
        );

        // An environment's sandbox chooses as the image's does.
        let environment = super::Unadmitted {
            sandbox: &keeping,
            supplies,
        };
        assert!(Sandbox::packages(&environment).is_some());
        assert_eq!(
            Packages::root(&environment)
                .expect_err("no essential package")
                .to_string(),
            laying.root().expect_err("no essential package").to_string()
        );
        let chosen = Packages::resolve(&environment, &Rootfs::new(), &["libc6".to_owned()])
            .expect("resolved");
        assert_eq!(
            chosen
                .iter()
                .flatten()
                .map(|chosen| chosen.name.as_str())
                .collect::<Vec<_>>(),
            ["libc6"]
        );
        assert_eq!(
            said(Packages::extract(
                &environment,
                &mut Rootfs::new(),
                std::slice::from_ref(&libc6)
            )),
            unread
        );
    }

    #[test]
    fn an_extractor_with_nothing_to_choose_from_or_nowhere_to_look_says_so() {
        use atomos_modulekit::packages::{Chosen, Packages};

        let temporary = directory("nothing");
        let at = temporary.path();
        let catalogue = catalogue();
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(DEB.to_vec()) };
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        let libc6 = Chosen {
            name: "libc6".to_owned(),
            version: "2.41-12+deb13u4".to_owned(),
            architecture: "amd64".to_owned(),
            file: wanted(),
        };
        let said =
            |refused: Result<Vec<String>, Refusal>| refused.expect_err("refused").to_string();
        let keeping = Keeping(at.to_path_buf());
        // A sandbox that hands nothing over.
        let archiveless = Archiveless(at.to_path_buf());
        let nowhere = Supplied {
            sandbox: &archiveless,
            supplies: Some(&supplies),
        };
        let none = said(nowhere.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
        assert!(none.contains("hands over no packages"), "{none}");

        // No supplies: nothing to choose from, whatever is asked.
        let unsupplied = Supplied {
            sandbox: &keeping,
            supplies: None,
        };
        let nothing = "this build verified no index to choose packages from";
        assert!(
            unsupplied
                .root()
                .expect_err("refused")
                .to_string()
                .contains(nothing)
        );
        assert!(
            unsupplied
                .resolve(&Rootfs::new(), &[])
                .expect_err("refused")
                .to_string()
                .contains(nothing)
        );
        assert!(said(unsupplied.extract(&mut Rootfs::new(), &[])).contains(nothing));
    }

    /// A module whose one step hands its programs the package at `path`, as
    /// a step that installs it would -- and one after it.
    struct Handing {
        id: &'static str,
        path: Option<&'static str>,
        after: &'static [&'static str],
    }

    impl atomos_modulekit::module::Module for Handing {
        fn id(&self) -> &'static str {
            self.id
        }
        fn cache_epoch(&self) -> u64 {
            1
        }
        fn installs_packages(&self) -> bool {
            self.path.is_some()
        }
        fn after(&self) -> &'static [&'static str] {
            self.after
        }
        fn steps(
            &self,
            _: &atomos_config::schema::Config,
            _: &atomos_modulekit::material::Generated,
        ) -> Result<Vec<atomos_modulekit::step::Step>, atomos_modulekit::module::Error> {
            Ok(vec![
                atomos_modulekit::step::Step::new(
                    self.id,
                    format!("step of {}", self.id),
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .writes_anything(),
            ])
        }
        fn run(
            &self,
            _: &atomos_modulekit::step::Step,
            build: &mut atomos_modulekit::build::Build<'_>,
        ) -> Result<(), atomos_modulekit::module::Error> {
            if let Some(path) = self.path {
                build
                    .sandbox
                    .fetch(&[Wanted {
                        path: path.to_owned(),
                        file: "handed.deb".to_owned(),
                        size: 1,
                    }])
                    .expect("handed");
            }
            // A program run, as a step that installs runs dpkg.
            build
                .sandbox
                .run(build.image, &[vec!["true".to_owned()]], &BTreeMap::new())
                .expect("ran");
            build
                .image
                .write(&format!("/{}", self.id), b"ran", 0o644)
                .expect("written");
            Ok(())
        }
    }

    /// What a build of a step handing `handed`, and one after it, keeps,
    /// its cache keeping each under what the resolver chose -- libc6, the
    /// one package of the root: each step's summary that was not kept, and
    /// why.
    fn kept_handing(handed: &'static str) -> Vec<(String, String)> {
        let temporary = directory("handing");
        let at = temporary.path();
        let table = [
            ("libc6", b"l".as_slice(), "required"),
            ("vim", b"v", "optional"),
        ]
        .iter()
        .fold(String::new(), |mut table, (name, bytes, priority)| {
            let sha256 = digest(bytes);
            let _ = writeln!(
                table,
                "{name}\t1\tamd64\t{sha256}\tpool/main/{name}.deb\t1\t0\t\t\t\tno\t{priority}\t\t\t"
            );
            table
        });
        let catalogue = Catalogue::of(&table, "debian", Some(crate::index::Component::Main))
            .expect("a kept table");
        let universe = crate::resolve::Universe::of(&catalogue);
        let fetch = |path: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            Ok(if path.ends_with("libc6.deb") {
                b"l".to_vec()
            } else {
                b"v".to_vec()
            })
        };
        let registry = atomos_modulekit::registry::Registry::new(vec![
            Box::new(Handing {
                id: "handing",
                path: Some(handed),
                after: &[],
            }),
            Box::new(Handing {
                id: "later",
                path: None,
                after: &["handing"],
            }),
        ])
        .expect("registers");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let plan = crate::plan::derive(&config, &registry, &crate::plan::Auxiliary::new())
            .expect("a plan");
        let installed =
            crate::installed::Installed::of(&plan, (&catalogue, &universe), Some(1_796_774_400));
        let cache = crate::store::Cache::at(at.join("cache"))
            .expect("a cache")
            .installing(Some(installed));
        let report = super::watched(
            &plan,
            &registry,
            &mut Rootfs::new(),
            &atomos_modulekit::sources::Sources::new("/nonexistent"),
            (
                &Keeping(at.to_path_buf()),
                Some(&Supplies {
                    catalogue: &catalogue,
                    universe: &universe,
                    fetch: &fetch,
                    epoch: Some(1_796_774_400),
                    admitted: None,
                    recipes: None,
                    downloads: None,
                    usage: &atomos_cache::usage::Usage::new(),
                }),
            ),
            &cache,
            &crate::progress::Silent,
        )
        .expect("built");
        report
            .unstored
            .into_iter()
            .map(|unstored| (unstored.summary, unstored.why))
            .collect()
    }

    #[test]
    fn a_step_handed_what_it_was_chosen_to_install_is_kept_under_it() {
        assert_eq!(
            kept_handing("debian/pool/main/libc6.deb"),
            Vec::<(String, String)>::new()
        );
    }

    #[test]
    fn a_step_handed_another_package_than_it_was_chosen_to_install_keeps_nothing_from_it_on() {
        // Kept under libc6, it would be served to a build whose libc6 is the
        // same and whose step installs anything at all (decision 0208).
        let why = "step 1 was handed 1 package(s) it was not chosen to install: kept under the \
                   packages it was chosen to install, it would be served for what it did not \
                   install (decision 0208)";
        assert_eq!(
            kept_handing("debian/pool/main/vim.deb"),
            [
                ("step of handing".to_owned(), why.to_owned()),
                ("step of later".to_owned(), why.to_owned()),
            ]
        );
    }

    #[test]
    fn a_step_is_held_to_being_handed_nothing_it_was_not_chosen_to_install() {
        let handed = BTreeSet::from(["a".to_owned()]);
        let chosen = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
        assert_eq!(
            super::unchosen(None, &handed, 3),
            None,
            "kept under no choice"
        );
        assert_eq!(super::unchosen(Some(&handed), &handed, 3), None);
        assert_eq!(
            super::unchosen(Some(&chosen), &handed, 3),
            None,
            "fewer than chosen keys it finer than it needs"
        );
        assert_eq!(
            super::unchosen(Some(&BTreeSet::new()), &chosen, 3).as_deref(),
            Some("step 3 was handed 2 package(s) it was not chosen to install")
        );
    }

    #[test]
    fn a_step_built_in_an_environment_the_archive_no_longer_names_is_kept_under_nothing() {
        let catalogue = catalogue();
        let fetch = |url: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            panic!("{url} fetched")
        };
        let supplies = Supplies {
            catalogue: &catalogue,
            universe: &crate::resolve::Universe::of(&catalogue),
            fetch: &fetch,
            epoch: None,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &atomos_cache::usage::Usage::new(),
        };
        let root = crate::keys::Key::root();
        assert_eq!(
            super::built_in(root, &[vec!["absent".to_owned()]], &supplies),
            None
        );
        let none = super::built_in(root, &[], &supplies).expect("no environment at all");
        assert_ne!(none, root, "how many environments is in the key");
        assert_eq!(super::built_in(root, &[], &supplies), Some(none));
    }
}
