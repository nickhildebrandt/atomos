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

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Download as Downloading, Downloads};
use atomos_modulekit::effects::Places;
use atomos_modulekit::facility::{Facility, Made, Package, Pinned, Recipe};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::{Built, Chosen, Implied, Packages, Root, Variant};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::{Looked, Record, Rootfs, Unrecorded};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::{Declared, Step};
use atomos_modulekit::written::Written;

use crate::index::Catalogue;
use crate::miss::{Miss, Outcome};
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
        module: ModuleId,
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
        module: ModuleId,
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
        module: ModuleId,
        /// The path, as the image keys it.
        path: String,
        /// The module that wrote it first.
        first: ModuleId,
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
        module: ModuleId,
        /// The path, as the image keys it.
        path: String,
        /// The module that wrote it.
        first: ModuleId,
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
        module: ModuleId,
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

    /// A step took its image out of the build's custody (roadmap M0.266):
    /// its module made the record of what was done through the image its
    /// own, or put another tree in the place of the one it was handed.
    #[error(
        "the {module} module took the image out of the build's custody{}: it took the record \
         of what was done through it, or put another tree in the place of the one it was \
         handed. A step is held to what it declared by that record (Q-106), and the cache \
         keeps its layer by it, so the build takes it, once a step, and no module does",
        crate::plan::declared_as(.declared.as_deref())
    )]
    Unrecorded {
        /// Which module.
        module: ModuleId,
        /// Where the configuration asked for the step.
        declared: Option<Box<Declared>>,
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

    /// For every step of the plan, in its order: its result from the cache,
    /// or why it ran as far as the run knows it (Q-312). What the build's
    /// manifest holds beside each step's key (§13), and from which
    /// [`crate::miss::explained`] says the rest, by the record of the build
    /// before.
    pub outcomes: Vec<Outcome>,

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

    /// The packages atomos built that the steps installed, as the steps
    /// noted them, whether a step ran or came from the cache: what the
    /// build's record names each by, which no index does (Q-084). One per
    /// name and architecture, as dpkg holds one: a later step's note of the
    /// same package is the one that stands.
    pub built: Vec<Built>,

    /// The directories laying the packages made below a link that names
    /// nothing, as the steps noted them, whether a step ran or came from the
    /// cache, in the order they were made: each said by the build
    /// (`directory-made-for-a-link`).
    pub implied: Vec<Implied>,
}

impl Report {
    /// What a step noted, taken out of the image, after what the steps before
    /// it noted.
    fn noted(&mut self, (noted, implied): (Vec<Built>, Vec<Implied>)) {
        for built in noted {
            self.built.retain(|noted| {
                (&noted.name, &noted.architecture) != (&built.name, &built.architecture)
            });
            self.built.push(built);
        }
        self.implied.extend(implied);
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
    /// The moment the programs stamp for now, in seconds since the epoch,
    /// handed to each as `SOURCE_DATE_EPOCH`: what `useradd` and
    /// `systemd-sysusers` write into `/etc/shadow`, and every other program
    /// that stamps a date and honours it, so that the same state gives the
    /// same bytes on any day (§13). While an image is built from Debian's
    /// archive it is the date of the Debian release's own suite's release
    /// file ([`crate::upstream::Asked::epoch`], Q-277 as refined on
    /// 2026-12-09); a base built from the base line takes its release
    /// index's date instead (decision 0300; roadmap M24.7).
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
    /// How much they may write (Q-308): the room of the step they run for,
    /// or of the build's own work. None runs nothing in a sandbox that
    /// holds its programs to a room ([`Grant::within`]).
    pub room: Option<Room>,
}

impl Supplied<'_> {
    /// The moment its programs stamp, where the build knows one.
    fn epoch(&self) -> Option<u64> {
        self.supplies.and_then(|supplies| supplies.epoch)
    }

    /// `go`, given `grant` as this sandbox's programs run under it: dated
    /// by the archive's state where the build has one ([`Grant::dated`]),
    /// and held to the room where it has one ([`Grant::within`]).
    fn lent<T>(&self, grant: &Grant, go: impl FnOnce(&Grant) -> T) -> T {
        let dated = self.epoch().map(|epoch| grant.dated(epoch));
        let dated = dated.as_ref().unwrap_or(grant);
        match self.room {
            Some(room) => go(&dated.within(room)),
            None => go(dated),
        }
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
    /// The module whose step this is, which a refusal of its recipe names.
    module: ModuleId,
    supplied: Supplied<'a>,
    used: AtomicBool,
    environment: Option<Unadmitted<'a>>,
    /// The downloads of the step, as the plan pinned them.
    downloads: &'a [Downloading],
}

/// A sandbox an environment is built in: the image's, given what the build
/// gives its programs, but for what the lock list admits into the image.
struct Unadmitted<'a> {
    sandbox: &'a dyn Sandbox,
    supplies: Supplies<'a>,
    /// The room of the step whose environment it is.
    room: Option<Room>,
}

impl Unadmitted<'_> {
    /// The sandbox and the supplies as one.
    fn supplied(&self) -> Supplied<'_> {
        Supplied {
            sandbox: self.sandbox,
            supplies: Some(&self.supplies),
            room: self.room,
        }
    }
}

impl Sandbox for Unadmitted<'_> {
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        self.supplied().run(image, grant)
    }

    fn ask(&self, image: &mut Rootfs, grant: &Grant) -> Result<Vec<u8>, Refusal> {
        self.supplied().ask(image, grant)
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

    fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
        self.supplied().build(recipe, grant)
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.sandbox.running(with);
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(self)
    }

    fn moment(&self) -> Option<u64> {
        self.supplied().moment()
    }
}

impl Packages for Unadmitted<'_> {
    fn root(&self, variant: Variant) -> Result<Root, Refusal> {
        self.supplied().root(variant)
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        self.supplied().resolve(held, names)
    }

    fn extract(&self, image: &mut Rootfs, packages: &[Chosen]) -> Result<Vec<String>, Refusal> {
        self.supplied().extract(image, packages)
    }
}

impl Supplied<'_> {
    /// What the build gives a recipe, where it gives anything.
    fn recipes(&self) -> Result<(&Catalogue, &crate::facility::Recipes<'_>), Refusal> {
        self.supplies
            .and_then(|supplies| Some((supplies.catalogue, supplies.recipes?)))
            .ok_or_else(|| {
                Refusal("this build gives no step anything to build from source with".to_owned())
            })
    }

    /// The result of the recipe `(what, key)`, as [`Facility::recipe`]
    /// gives it, a refusal named by `module`: the step's that asked, or
    /// [`BUILD`] where the build's own programs did.
    fn made(
        &self,
        module: ModuleId,
        (what, key): (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        // Given only where there are recipes (`facility` above).
        let refused = |refusal| atomos_modulekit::module::Error::sandboxed(module, what, refusal);
        let (_, recipes) = self.recipes().map_err(refused)?;
        recipes.made((what, key), build)
    }

    /// The environment a recipe builds in, as [`Facility::kept_environment`]
    /// gives it, laid in `sandbox`: the facility's environment -- the
    /// supplied sandbox, or the step's that admits what the lock list does
    /// not pin for the image.
    fn kept_environment_in(
        &self,
        sandbox: &dyn Sandbox,
        (named, laying): (&[String], &[(ModuleId, u64)]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        let doing = "the environment a recipe builds in";
        let refused = |refusal| atomos_modulekit::module::Error::sandboxed(BUILD, doing, refusal);
        let (_, recipes) = self.recipes().map_err(refused)?;
        let supplies = self.supplied().map_err(refused)?;
        let state = crate::environment::State {
            catalogue: supplies.catalogue,
            universe: supplies.universe,
            epoch: supplies.epoch,
        };
        let variant = atomos_modulekit::facility::VARIANT;
        crate::environment::kept_or_laid(
            (recipes.cache, state),
            (variant, named),
            (laying, lay),
            sandbox,
        )
        .map(|laid| (laid.root, laid.made))
        .map_err(|error| match error {
            crate::environment::Error::Unlaid(error) => error,
            other => refused(Refusal(atomos_error::said(&other))),
        })
    }
}

/// The name a refusal of the build's own facility carries, where no
/// module's step asked: atomos's own programs ([`crate::programs`]).
const BUILD: ModuleId = ModuleId::new("build");

/// The build facility its programs run in: what the build gives a recipe,
/// and itself as the environment's sandbox -- the facility atomos's own
/// programs are built in ([`crate::programs`]), and the one a step that
/// builds from source is given, through the step's watched sandbox.
impl Facility for Supplied<'_> {
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
        self.recipes()?;
        let supplies = self.supplied()?;
        crate::facility::packages(supplies.catalogue, supplies.universe, names)
    }

    fn kept_environment(
        &self,
        environment: (&[String], &[(ModuleId, u64)]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        self.kept_environment_in(self, environment, lay)
    }

    fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
        self.recipes()?.1.source(pinned)
    }

    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        self.made(BUILD, recipe, build)
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        // The signing's phase on a command's timeline (roadmap M15.49).
        let _signing = tracing::info_span!("sign").entered();
        self.recipes()?.1.sign_module(module)
    }

    fn environment(&self) -> &dyn Sandbox {
        self
    }
}

/// The supplied sandbox's facility, but for the environment: built and used
/// in the sandbox that admits what the lock list does not pin for the image,
/// where the build has one.
impl Facility for Watched<'_> {
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
        Facility::packages(&self.supplied, names)
    }

    fn kept_environment(
        &self,
        environment: (&[String], &[(ModuleId, u64)]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        self.supplied
            .kept_environment_in(Facility::environment(self), environment, lay)
    }

    fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
        self.supplied.source(pinned)
    }

    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        // A refusal names the module whose step asked.
        self.supplied.made(self.module, recipe, build)
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.supplied.sign_module(module)
    }

    /// What the facility's doors run, ask and build in: never the step's
    /// watched sandbox, so that a recipe built through it leaves the step
    /// unmarked. No program of it touches the image -- its root is the
    /// environment, read-only, and only its output comes back, for the step
    /// to place -- so the step is held to what it writes, as one that ran no
    /// program is.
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
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        // Ordering: Relaxed -- a mark that publishes no data; it is read once the step's
        // `run`, which borrows this sandbox, has returned (`ran`).
        self.used.store(true, Ordering::Relaxed);
        self.supplied.run(image, grant)
    }

    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        self.supplied.fetch(wanted)
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.supplied.running(with);
    }

    /// Its own, where the build gave what one is made of; else the one the
    /// sandbox gives, if any -- a test's that builds nothing.
    fn facility(&self) -> Option<&dyn Facility> {
        match self.supplied.recipes() {
            Ok(_) => Some(self),
            Err(_) => Sandbox::facility(&self.supplied),
        }
    }
    fn packages(&self) -> Option<&dyn Packages> {
        Sandbox::packages(&self.supplied)
    }

    /// Its own: the step's downloads, as the plan pinned them.
    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(self)
    }

    fn moment(&self) -> Option<u64> {
        self.supplied.moment()
    }
}

impl Sandbox for Supplied<'_> {
    /// The step's programs, lent their grant dated and held to the step's room.
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        self.lent(grant, |grant| self.sandbox.run(image, grant))
    }

    /// As [`Supplied::run`].
    fn ask(&self, image: &mut Rootfs, grant: &Grant) -> Result<Vec<u8>, Refusal> {
        self.lent(grant, |grant| self.sandbox.ask(image, grant))
    }

    /// As [`Supplied::run`]: the recipe's programs dated by the archive's
    /// state where the grant gives them no moment of their own.
    fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
        match self.epoch() {
            Some(epoch) => self.sandbox.build(recipe, &grant.dated(epoch)),
            None => self.sandbox.build(recipe, grant),
        }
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
                let url = unquoted(&one.url)
                    .ok_or_else(|| refused(format!("{} is not an address", one.url)))?;
                let entry = supplies.catalogue.at(&url).ok_or_else(|| {
                    refused(format!(
                        "the programs want {url}, which no index this build verified names"
                    ))
                })?;
                if let Some(admitted) = supplies.admitted
                    && !admitted.sha256.contains(&entry.sha256)
                {
                    return Err(refused(format!(
                        "not as locked: the programs want {url}, which the lock list does not pin \
                         for {}: a build held to it installs nothing else. `atomos build` \
                         without --locked adds it to the lock list",
                        admitted.image
                    )));
                }
                Ok(crate::pool::Package {
                    url,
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
                atomos_error::said(&error)
            ))
        })?;
        let started = std::time::Instant::now();
        let handed = crate::pool::Pool::at(kept.join(crate::pool::DIRECTORY))
            .hand_over(&packages, supplies.fetch, &archives)
            .map_err(|error| refused(atomos_error::said(&error)))?;
        for package in &packages {
            supplies.usage.note(
                atomos_cache::places::POOL,
                &format!("{}{}", package.sha256, atomos_cache::places::POOL_ENDING),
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

    /// The build's, where it knows the archive's state; else the
    /// sandbox's, if any -- a test's that stands for a build.
    fn moment(&self) -> Option<u64> {
        self.epoch().or_else(|| self.sandbox.moment())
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
    fn root(&self, variant: Variant) -> Result<Root, Refusal> {
        // A span the timeline times (roadmap M15.49): the resolver's share of
        // the step, apart from fetching and installing.
        let _resolving = tracing::info_span!("resolve").entered();
        crate::resolve::root(self.supplied()?.universe, variant)
            .map_err(|error| Refusal(atomos_error::said(&error)))
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        let _resolving = tracing::info_span!("resolve").entered();
        let held =
            crate::resolve::Held::of(held).map_err(|error| Refusal(atomos_error::said(&error)))?;
        crate::resolve::install(self.supplied()?.universe, &held, names)
            .map_err(|error| Refusal(atomos_error::said(&error)))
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
                        atomos_error::said(&error)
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
        crate::bootstrap::extract(image, &read).map_err(|error| Refusal(atomos_error::said(&error)))
    }
}

/// An address as apt prints it, its `%xx` escapes undone -- as the index
/// names the file.
fn unquoted(url: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(url.len());
    let mut rest = url.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'%' {
            let hex = after.get(..2)?;
            bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = &after[2..];
        } else {
            bytes.push(byte);
            rest = after;
        }
    }
    String::from_utf8(bytes).ok()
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
    module: ModuleId,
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
    (image, record): (&mut Rootfs, &Record),
    sources: &Sources,
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    written: &Written,
) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let Planned { step, module, .. } = planned;
    let module = *module;
    // What was read before the step is nobody's step's.
    record
        .take_looked_at(image)
        .map_err(unrecorded(step, module))?;
    // Every run of the step's programs, in the image or in an environment
    // the facility gives it, is held to the step's room (Q-308).
    let watched = Watched {
        module,
        supplied: Supplied {
            sandbox,
            supplies,
            room: step.room,
        },
        used: AtomicBool::new(false),
        environment: supplies.map(|supplies| Unadmitted {
            sandbox,
            supplies: Supplies {
                admitted: None,
                ..*supplies
            },
            room: step.room,
        }),
        downloads: &step.downloads,
    };
    // What the step declared it reads, and nothing else: each is in its key.
    let declared = sources.declared(&step.needs);
    let mut build = Build {
        image,
        sources: &declared,
        sandbox: &watched,
        written,
    };
    implementation
        .legacy()
        .ok_or_else(|| atomos_modulekit::module::Error::Unsupported {
            module,
            problem: format!(
                "it plans no legacy step, and was asked to run \"{}\"",
                step.summary
            ),
        })
        .and_then(|legacy| legacy.run(step, &mut build))
        .map_err(|source| Error::Step {
            position,
            total,
            summary: step.summary.clone(),
            declared: step.declared.clone().map(Box::new),
            source,
        })?;
    // Ordering: Relaxed -- a mark that publishes no data; every store happened on this
    // thread, or on one that borrowed `watched` and so ended, joined, before `run` returned.
    held_to_the_rules(
        step,
        module,
        (image, record),
        written,
        watched.used.load(Ordering::Relaxed),
    )
}

/// The refusal of a step whose image is no longer in the build's custody
/// ([`Error::Unrecorded`]).
fn unrecorded(step: &Step, module: ModuleId) -> impl FnOnce(Unrecorded) -> Error {
    let declared = step.declared.clone().map(Box::new);
    move |Unrecorded| Error::Unrecorded { module, declared }
}

/// The packages a step's layer built and the ones it implied, taken from
/// `record`, so that what the next step's layer notes is the next step's.
fn built_and_implied(
    record: &Record,
    image: &mut Rootfs,
    step: &Step,
    module: ModuleId,
) -> Result<(Vec<Built>, Vec<Implied>), Error> {
    Ok((
        record.take_built(image).map_err(unrecorded(step, module))?,
        record
            .take_implied(image)
            .map_err(unrecorded(step, module))?,
    ))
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
/// any other module's. And first, that the image is still in the build's
/// custody: a module that took its record, or swapped the image for
/// another, left nothing to hold it to.
fn held_to_the_rules(
    step: &Step,
    module: ModuleId,
    (image, record): (&mut Rootfs, &Record),
    written: &Written,
    ran_a_program: bool,
) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let looked = record
        .take_looked_at(image)
        .map_err(unrecorded(step, module))?;
    let by_module = image.by_modules().clone();
    let new_directories = image.new_directories().clone();
    let changed = record
        .take_changes(image)
        .map_err(unrecorded(step, module))?;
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
    module: ModuleId,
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
/// past the packages, under the archive's state as well; for a step that
/// signs what it installs, under the key that signed it too -- a result
/// signed with one key is never served to a build with another.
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
                .is_some_and(|stored| cache.holds(&stored))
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
    // changes start here, and the record of them is the build's alone.
    let record = image.recorded();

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
    for (index, planned) in plan.steps.iter().enumerate() {
        let position = index + 1;
        progress.began(index);
        let Planned {
            step,
            module,
            key,
            installs,
        } = planned;
        let module = *module;
        past_packages |= *installs;

        let Some(implementation) = registry.get(module) else {
            return Err(Error::Unknown {
                position,
                total,
                module,
            });
        };
        let stored = stored_at(cache, key, past_packages, implementation, supplies);

        // Asked before the module is, because a step whose result is known is
        // a step whose module is never called at all.
        let restored = match &stored {
            Some(stored) if !installed_afresh => {
                cache
                    .restore(stored, image)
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
            // The changes the layer made are the step's own, and the step is
            // not going to run: taken here, so that the next step's layer is
            // what the next step did.
            record
                .take_changes(image)
                .map_err(unrecorded(step, module))?;
            // Recorded as the step would have recorded it, so that whether a
            // second writer is refused does not depend on what was in the
            // cache: the layer marks which of its paths the module wrote
            // itself, whether or not the step also ran the sandbox.
            one_writer(step, module, &by_module, image, &written)?;
            written.wrote(module, &by_module);
            report.wrote.push(by_module);
            report.noted(built_and_implied(&record, image, step, module)?);
            let summary = &step.summary;
            tracing::info!("step {position} of {total}, {summary:?}: from the cache");
            tracing::debug!("step {position}: {key}");
            report.reused.push(step.summary.clone());
            report.outcomes.push(Outcome::FromTheCache);
            progress.ended(index, Ended::FromTheCache);
            continue;
        }

        let miss = if !cache.serves() {
            Miss::Unasked
        } else if installed_afresh {
            Miss::AfterPackages
        } else if stored.is_none() {
            Miss::ArchiveUnknown
        } else {
            Miss::Absent
        };
        let started = std::time::Instant::now();
        // What the step uses while it runs is what its result is made of:
        // kept beside it, so that it stays as long as the result does.
        let scope = cache.scope();
        let (changed, by_module) = ran(
            implementation,
            planned,
            (position, total),
            (image, &record),
            sources,
            (sandbox, supplies),
            &written,
        )?;
        let references = scope.ended();
        installed_afresh |= *installs;
        written.wrote(module, &by_module);
        let kept = stored.map_or(Err(crate::store::Error::Unstated), |stored| {
            cache.keep(&stored, image, (&changed, &by_module), &references)
        });
        // Kept with the step's layer first, so that a step from the cache
        // notes them again.
        report.noted(built_and_implied(&record, image, step, module)?);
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
        report.outcomes.push(Outcome::Ran(miss));
        report.wrote.push(by_module);
        progress.ended(index, Ended::Ran);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    //! What a build gives its steps' programs in place of a network (§15.5).

    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_modulekit::facility::{Facility, Recipe};
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::room::Room;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{
        Dpkg, Grant, Holder, Refusal, SOURCE_DATE_EPOCH, Sandbox, Wanted,
    };

    use super::{Supplied, Supplies, Unadmitted, Watched, unquoted};
    use crate::index::Catalogue;
    use crate::manifest::digest;

    /// A sandbox that answers every question with the question, and keeps
    /// the programs it was asked to run, and under whose grant.
    #[derive(Default)]
    struct Answering {
        ran: Mutex<Vec<(Holder, Vec<String>)>>,
        given: Mutex<Vec<BTreeMap<String, String>>>,
        /// The room each grant it was lent came with, run or asked.
        rooms: Mutex<Vec<Option<Room>>>,
    }

    impl Sandbox for Answering {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            self.rooms
                .lock()
                .expect("held by nobody")
                .push(grant.room());
            let commands = grant.commands();
            let environment = grant.variables();
            self.ran.lock().expect("held by nobody").extend(
                commands
                    .iter()
                    .map(|command| (grant.holder(), command.clone())),
            );
            self.given
                .lock()
                .expect("held by nobody")
                .push(environment.clone());
            Ok(())
        }
        fn ask(&self, _: &mut Rootfs, grant: &Grant) -> Result<Vec<u8>, Refusal> {
            self.rooms
                .lock()
                .expect("held by nobody")
                .push(grant.room());
            let command = grant.asked();
            let environment = grant.variables();
            self.given
                .lock()
                .expect("held by nobody")
                .push(environment.clone());
            Ok(format!("asked {}", command.join(" ")).into_bytes())
        }
        /// The grant's commands kept as a run's, under its holder, and its
        /// variables as given: nothing built.
        fn build(&self, _: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
            self.ran.lock().expect("held by nobody").extend(
                grant
                    .commands()
                    .iter()
                    .map(|command| (grant.holder(), command.clone())),
            );
            self.given
                .lock()
                .expect("held by nobody")
                .push(grant.variables().clone());
            Ok(Rootfs::new())
        }
        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            with(&[41, 42]);
        }
    }

    /// A recipe a step builds reaches the sandbox the environment is laid
    /// in through the facility's door, every command under the build
    /// facility's grant, its programs stamping the archive's moment as a
    /// run's do, and leaves the step unmarked: its programs wrote nothing of
    /// the image, so the step is held to what it declares it writes
    /// (requirement M24.6, a recipe built through the facility; CONTRIBUTING
    /// §15.11; Q-277, Q-106; technique: one path per wrapper -- the
    /// facility, the environment's sandbox, the build's; oracle: what the
    /// sandbox was given, under whose grant, and the step's mark).
    #[test]
    fn a_recipe_is_built_under_the_facility_s_grant_stamped_leaving_the_step_unmarked() {
        let answering = Answering::default();
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
        let catalogue = catalogue();
        let usage = atomos_cache::usage::Usage::new();
        let universe = crate::resolve::Universe::of(&catalogue);
        let dated = || Supplies {
            catalogue: &catalogue,
            universe: &universe,
            fetch: &fetch,
            epoch: Some(1_796_774_400),
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &usage,
        };
        let watched = Watched {
            module: ModuleId::new("zfs"),
            supplied: Supplied {
                sandbox: &answering,
                supplies: None,
                room: None,
            },
            used: AtomicBool::new(false),
            environment: Some(Unadmitted {
                sandbox: &answering,
                supplies: dated(),
                room: None,
            }),
            downloads: &[],
        };
        let facility: &dyn Facility = &watched;
        let commands = [vec!["make".to_owned()]];
        let its = BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "0".to_owned())]);
        let root = Rootfs::new();
        let recipe = Recipe {
            root: &root,
            sources: &[],
            declared: &BTreeMap::new(),
        };
        // Ordering: Relaxed -- a mark that publishes no data, read on the thread that made
        // it, before anything borrowed `watched`.
        assert!(!watched.used.load(Ordering::Relaxed));
        let built = facility
            .build(&recipe, &commands, &BTreeMap::new())
            .expect("built");
        assert!(built.entries().is_empty());
        // Ordering: Relaxed -- a mark that publishes no data; every store happened on this
        // thread, or on one that borrowed `watched` and so ended before `build` returned.
        assert!(
            !watched.used.load(Ordering::Relaxed),
            "no program of the step's ran over the image"
        );
        // A recipe's own moment stands, as a step's does.
        facility.build(&recipe, &commands, &its).expect("built");
        assert_eq!(
            answering.ran.lock().expect("held by nobody").as_slice(),
            [
                (Holder::BuildFacility, vec!["make".to_owned()]),
                (Holder::BuildFacility, vec!["make".to_owned()])
            ]
        );
        assert_eq!(
            answering.given.lock().expect("held by nobody").as_slice(),
            [
                BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())]),
                its.clone(),
            ]
        );
    }

    #[test]
    fn a_build_that_gives_no_recipe_lays_no_environment_for_one() {
        // The build's own facility, where the build gives no step anything
        // to build from source with: the environment refused by the build's
        // name, nothing laid and nothing run.
        let answering = Answering::default();
        let facility: &dyn Facility = &Supplied {
            sandbox: &answering,
            supplies: None,
            room: None,
        };
        let refused = facility
            .kept_environment((&["make".to_owned()][..], &[][..]), &|_, _, _| {
                panic!("laid without a recipe's supplies")
            })
            .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("this build gives no step anything to build from source with"),
            "{said}"
        );
        assert!(answering.ran.lock().expect("held by nobody").is_empty());
    }

    /// Verifies: Q-308. Technique: partition (room, none; image, environment; run, ask). Oracle: specification (the room the step declared).
    /// Every run held to its step's room: what a step runs or asks, in the
    /// image or in the environment the facility gives it, reaches the sandbox
    /// under the step's room, dated as before; a sandbox lent no room lends
    /// none.
    #[test]
    fn every_program_a_step_runs_is_held_to_its_step_s_room() {
        let answering = Answering::default();
        let room = Room::mebibytes(64, 4096);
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
        let mut image = Rootfs::new();
        let held: &dyn Sandbox = &Supplied {
            sandbox: &answering,
            supplies: Some(&dated),
            room: Some(room),
        };
        held.dpkg(&mut image, &[Dpkg::Audit], &BTreeMap::new())
            .expect("ran");
        let environment: &dyn Sandbox = &super::Unadmitted {
            sandbox: &answering,
            supplies: Supplies {
                admitted: None,
                ..dated
            },
            room: Some(room),
        };
        environment
            .dpkg(&mut image, &[Dpkg::Audit], &BTreeMap::new())
            .expect("ran");
        let unheld: &dyn Facility = &Supplied {
            sandbox: &answering,
            supplies: None,
            room: None,
        };
        unheld
            .ask(&mut image, &["date".to_owned()], &BTreeMap::new())
            .expect("asked");
        assert_eq!(
            answering.rooms.lock().expect("held by nobody").as_slice(),
            [Some(room), Some(room), None]
        );
        assert_eq!(
            answering.given.lock().expect("held by nobody")[0],
            BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "1796774400".to_owned())]),
            "and dated as every grant is"
        );
    }

    #[test]
    fn every_program_is_given_the_archive_s_moment_unless_its_step_gives_one() {
        // Q-277: the date of the release's own suite, as SOURCE_DATE_EPOCH,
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
            room: None,
        };
        let mut image = Rootfs::new();
        let own = BTreeMap::from([("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned())]);
        let sandbox: &dyn Sandbox = &supplied;
        sandbox.dpkg(&mut image, &[Dpkg::Audit], &own).expect("ran");
        let facility: &dyn Facility = &supplied;
        facility
            .ask(&mut image, &["date".to_owned()], &BTreeMap::new())
            .expect("asked");
        let its = BTreeMap::from([(SOURCE_DATE_EPOCH.to_owned(), "0".to_owned())]);
        facility
            .run(&mut image, &[vec!["touch".to_owned()]], &its)
            .expect("ran");
        let undated: &dyn Facility = &Supplied {
            sandbox: &answering,
            supplies: None,
            room: None,
        };
        undated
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
        // Each under the grant of the door it came through, passed on as
        // it was given.
        assert_eq!(
            answering.ran.lock().expect("held by nobody").as_slice(),
            [
                (
                    Holder::PackageModule,
                    vec!["/usr/bin/dpkg".to_owned(), "--audit".to_owned()]
                ),
                (Holder::BuildFacility, vec!["touch".to_owned()]),
                (Holder::BuildFacility, vec!["true".to_owned()]),
            ]
        );
    }

    /// A sandbox that stands for a build of a known moment, and runs
    /// nothing.
    struct Dated;

    impl Sandbox for Dated {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }
        fn moment(&self) -> Option<u64> {
            Some(1_700_000_000)
        }
    }

    #[test]
    fn a_module_reads_the_archive_s_moment_through_every_wrapper_and_a_test_s_beneath() {
        // Q-277: the image's date a module writes -- the time service's
        // bound (decision 0207) -- is the moment the programs stamp, through
        // the step's sandbox and an environment's alike; a test's sandbox,
        // standing for a build with no state, answers its own.
        let fetch =
            |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
        let catalogue = catalogue();
        let universe = crate::resolve::Universe::of(&catalogue);
        let usage = atomos_cache::usage::Usage::new();
        let dated = |epoch| Supplies {
            catalogue: &catalogue,
            universe: &universe,
            fetch: &fetch,
            epoch,
            admitted: None,
            recipes: None,
            downloads: None,
            usage: &usage,
        };
        let known = dated(Some(1_796_774_400));
        let watched = |supplies, sandbox: &'static dyn Sandbox| Watched {
            module: ModuleId::new("zfs"),
            supplied: Supplied {
                sandbox,
                supplies,
                room: None,
            },
            used: AtomicBool::new(false),
            environment: None,
            downloads: &[],
        };
        assert_eq!(watched(Some(&known), &Dated).moment(), Some(1_796_774_400));
        assert_eq!(watched(None, &Dated).moment(), Some(1_700_000_000));
        let unknown = dated(None);
        assert_eq!(
            watched(Some(&unknown), &Dated).moment(),
            Some(1_700_000_000)
        );
        let environment = super::Unadmitted {
            sandbox: &Dated,
            supplies: dated(Some(1_796_774_400)),
            room: None,
        };
        assert_eq!(environment.moment(), Some(1_796_774_400));
        assert_eq!(
            Supplied {
                sandbox: &Answering::default(),
                supplies: None,
                room: None,
            }
            .moment(),
            None
        );
    }

    #[test]
    fn a_step_s_programs_reach_the_sandbox_and_mark_the_step() {
        // A step that ran a program in the image can have written
        // anywhere, and is held to having said so: it marks the step, and
        // reaches the sandbox as it was given.
        let answering = Answering::default();
        let watched = || Watched {
            module: ModuleId::new("packages"),
            supplied: Supplied {
                sandbox: &answering,
                supplies: None,
                room: None,
            },
            used: AtomicBool::new(false),
            environment: None,
            downloads: &[],
        };
        let mut image = Rootfs::new();
        let running = watched();
        let sandbox: &dyn Sandbox = &running;
        sandbox
            .dpkg(&mut image, &[Dpkg::Audit], &BTreeMap::new())
            .expect("ran");
        // Ordering: Relaxed -- the mark is set and read on this same thread.
        assert!(running.used.load(Ordering::Relaxed));
        assert_eq!(
            answering.ran.lock().expect("held by nobody").as_slice(),
            [(
                Holder::PackageModule,
                vec!["/usr/bin/dpkg".to_owned(), "--audit".to_owned()]
            )]
        );
        // What a recipe asks of its environment is asked there, of the
        // facility's sandbox -- not of the image's, so the step is not
        // marked for it -- and answered as it was said.
        let asking = watched();
        let facility: &dyn Facility = &asking;
        let asked = ["dpkg".to_owned(), "--print-architecture".to_owned()];
        assert_eq!(
            facility
                .ask(&mut image, &asked, &BTreeMap::new())
                .expect("answered"),
            b"asked dpkg --print-architecture"
        );
        // Ordering: Relaxed -- the mark would be set and is read on this same thread.
        assert!(!asking.used.load(Ordering::Relaxed));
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
        // Ordering: Relaxed -- the mark would be set and is read on this same thread.
        assert!(!fetching.used.load(Ordering::Relaxed));
        // What the watchdog ends at a step's limit is the sandbox's own runs,
        // through every wrapper (decision 0051): not the default of none,
        // which would let a step run on past its limit.
        let mut handed = Vec::new();
        watched().running(&mut |helpers| handed.extend_from_slice(helpers));
        assert_eq!(handed, [41, 42]);
    }

    #[test]
    fn a_step_of_a_build_that_gives_nothing_to_build_from_source_with_is_refused_its_recipe() {
        // Technique: error guessing -- the facility's recipe asked of a
        // build that gives none, which `facility` never hands a step: the
        // refusal names the recipe and the module that asked -- the step's,
        // or the build's own where its programs asked -- and nothing is
        // built for it. Oracle: `Supplied::made`, its one refusal.
        use atomos_modulekit::facility::Facility as _;
        let answering = Answering::default();
        let watched = Watched {
            module: ModuleId::new("zfs"),
            supplied: Supplied {
                sandbox: &answering,
                supplies: None,
                room: None,
            },
            used: AtomicBool::new(false),
            environment: None,
            downloads: &[],
        };
        assert!(
            atomos_modulekit::sandbox::Sandbox::facility(&watched).is_none(),
            "no facility handed out"
        );
        let refused = watched
            .recipe(("the test's recipe", &[1; 32]), &mut || {
                panic!("built for a build that gives nothing to build with")
            })
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "zfs: the test's recipe: this build gives no step anything to build from source with"
        );
        let refused = watched
            .supplied
            .recipe(("the test's recipe", &[1; 32]), &mut || {
                panic!("built for a build that gives nothing to build with")
            })
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "build: the test's recipe: this build gives no step anything to build from source with"
        );
    }

    /// A step whose module has no legacy part reaches no module: the build
    /// refuses it, naming the step, the module and what it was asked, and
    /// runs nothing for it (requirement: a module that plans no legacy
    /// step has nothing to run, `Module::legacy`; technique: fault-injection
    /// -- a step no plan of the module's makes; oracle: the refusal's
    /// words, the sandbox asked nothing and the image untouched).
    #[test]
    fn a_step_of_a_module_with_no_legacy_part_is_refused_and_nothing_runs() {
        struct Declaring;
        impl atomos_modulekit::module::Module for Declaring {
            fn id(&self) -> ModuleId {
                ModuleId::new("declaring")
            }
        }
        let planned = crate::plan::Planned {
            step: atomos_modulekit::step::Step::new(
                ModuleId::new("declaring"),
                "write something",
                atomos_modulekit::limit::Limit::minutes(1),
            ),
            module: ModuleId::new("declaring"),
            key: crate::keys::Key::root(),
            installs: false,
        };
        let answering = Answering::default();
        let mut image = Rootfs::new();
        let record = image.recorded();
        let refused = super::ran(
            &Declaring,
            &planned,
            (1, 1),
            (&mut image, &record),
            &atomos_modulekit::sources::Sources::new(std::path::PathBuf::new()),
            (&answering, None),
            &atomos_modulekit::written::Written::default(),
        )
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "step 1 of 1, \"write something\": declaring: it plans no legacy step, and was asked \
             to run \"write something\""
        );
        assert!(
            answering.ran.lock().expect("held by nobody").is_empty(),
            "nothing ran"
        );
        assert!(image.is_empty(), "the image untouched");
    }

    /// A sandbox that runs nothing and keeps its packages in a directory,
    /// its archives beside its pool.
    struct Keeping(std::path::PathBuf);

    impl Sandbox for Keeping {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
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
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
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
            "http://archive/debian",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table")
    }

    fn wanted() -> Wanted {
        Wanted {
            url: "http://archive/debian/pool/main/g/glibc/libc6_2.41-12%2bdeb13u4_amd64.deb"
                .to_owned(),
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
            room: None,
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
        // By the address the index names, `+` and all, and no larger than apt said.
        assert_eq!(
            asked.lock().expect("held by nobody").as_slice(),
            [(
                "http://archive/debian/pool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb"
                    .to_owned(),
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
                atomos_cache::places::POOL,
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
                room: None,
            }
            .fetch(&[wanted()])
            .map_err(|refused| atomos_error::said(&refused))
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
                room: None,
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
            url: "http://elsewhere/evil.deb".to_owned(),
            ..wanted()
        };
        assert!(
            refused(DEB, elsewhere).contains("which no index this build verified names"),
            "another address"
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
            room: None,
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
    fn a_fetch_with_nowhere_to_put_the_file_or_no_address_is_refused_and_says_why() {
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
                room: None,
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
        // An address apt could not have meant.
        let broken = Wanted {
            url: "http://archive/debian/%zz".to_owned(),
            ..wanted()
        };
        let said = refused(&Keeping(at.to_path_buf()), broken);
        assert!(said.contains("is not an address"), "{said}");
        // A directory nothing may be written into: the file it would have
        // been is named.
        let archives = at.join("archives");
        atomos_testkit::mode::set(&archives, 0o500).expect("closed");
        let said = refused(&Keeping(at.to_path_buf()), wanted());
        atomos_testkit::mode::set(&archives, 0o700).expect("open again");
        assert!(said.contains("libc6_2.41-12+deb13u4_amd64.deb: "), "{said}");
    }

    #[test]
    fn the_extractor_lays_only_the_file_the_index_names_where_it_was_handed_over() {
        use atomos_modulekit::packages::{Chosen, Packages, Variant};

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
            room: None,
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
            atomos_error::said(&unknown)
        );

        // An environment's sandbox chooses as the image's does.
        let environment = super::Unadmitted {
            sandbox: &keeping,
            supplies,
            room: None,
        };
        assert!(Sandbox::packages(&environment).is_some());
        assert_eq!(
            Packages::root(&environment, Variant::Required)
                .expect_err("no essential package")
                .to_string(),
            laying
                .root(Variant::Required)
                .expect_err("no essential package")
                .to_string()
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
        use atomos_modulekit::packages::{Chosen, Packages, Variant};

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
            room: None,
        };
        let none = said(nowhere.extract(&mut Rootfs::new(), std::slice::from_ref(&libc6)));
        assert!(none.contains("hands over no packages"), "{none}");

        // No supplies: nothing to choose from, whatever is asked.
        let unsupplied = Supplied {
            sandbox: &keeping,
            supplies: None,
            room: None,
        };
        let nothing = "this build verified no index to choose packages from";
        assert!(
            unsupplied
                .root(Variant::Required)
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

    #[test]
    fn an_address_apt_quoted_is_the_one_the_index_names() {
        assert_eq!(
            unquoted("http://a/libc6_2.41-12%2bdeb13u4_amd64.deb").as_deref(),
            Some("http://a/libc6_2.41-12+deb13u4_amd64.deb")
        );
        assert_eq!(unquoted("http://a/b%3A1").as_deref(), Some("http://a/b:1"));
        for broken in ["http://a/%", "http://a/%2", "http://a/%zz", "http://a/%ff"] {
            assert_eq!(unquoted(broken), None, "{broken}");
        }
    }
}
