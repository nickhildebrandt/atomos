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

use atomos_composition::Resource;
use atomos_config::conflicts::TakenOver;
use atomos_journal::entry::FieldName;
use atomos_journal::event;
use atomos_journal::message::build::{STEP_FROM_THE_CACHE, STEP_RAN};
use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Download as Downloading, Downloads, Laid, Pin};
use atomos_modulekit::effects::Places;
use atomos_modulekit::facility::{Facility, Made, Package, Recipe};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::{Built, Chosen, Implied, Packages, Root, Variant};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::{Looked, Record, Rootfs, Unrecorded};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::{Declared, Step};
use atomos_modulekit::written::Written;
use atomos_objects::NormalPath;

use crate::build::{POSITION, TOOK};
use crate::index::Catalogue;
use crate::miss::{Miss, Outcome};
use crate::plan::{Plan, Planned};
use crate::progress::{Ended, Progress, Silent};
use crate::store::{Cache, Unstored};

/// The debug line of the packages a package step's program asked for,
/// handed over: how many were fetched ([`FETCHED`]), of how many bytes
/// ([`BYTES`]), how many the pool held ([`POOLED`]), and how long it took
/// ([`TOOK`]).
pub const PACKAGES_FETCHED: &str = "packages fetched";

/// The debug line of a step taken from the cache: its position
/// ([`POSITION`]) and the key its result is kept under ([`KEY`]).
pub const STEP_FOUND: &str = "a step found";

/// The debug line of a step that ran: its position ([`POSITION`]), the key
/// its result is kept under ([`KEY`]), how many paths it changed
/// ([`PATHS`]) and whether its result was kept ([`KEPT`]).
pub const STEP_CHANGED: &str = "a step changed the tree";

/// How many packages were fetched.
pub const FETCHED: FieldName = FieldName::new("ATOMOS_PACKAGES_FETCHED");

/// How many bytes a line tells of.
pub const BYTES: FieldName = FieldName::new("ATOMOS_BYTES");

/// How many packages the pool already held.
pub const POOLED: FieldName = FieldName::new("ATOMOS_PACKAGES_POOLED");

/// The key a step's result is kept under.
pub const KEY: FieldName = FieldName::new("ATOMOS_STEP_KEY");

/// How many paths a step changed.
pub const PATHS: FieldName = FieldName::new("ATOMOS_PATHS_CHANGED");

/// Whether a step's result was kept: `true` or `false`.
pub const KEPT: FieldName = FieldName::new("ATOMOS_STEP_KEPT");

atomos_error::error! {
    /// What went wrong while building.
    ///
    /// Where a step was declared is boxed in each variant that carries it: it is
    /// there for the message, and unboxed it would make every `Result` this
    /// module returns larger than a failure is worth.
    #[derive(Debug)]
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
            crate::plan::declared_as(declared.as_deref())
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
            crate::plan::declared_as(declared.as_deref())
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
            crate::plan::declared_as(declared.as_deref())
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
            crate::plan::declared_as(declared.as_deref())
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
            crate::plan::declared_as(declared.as_deref())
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

        /// Another machine of the run failed first, and the run starts nothing
        /// more ([`crate::actions`]).
        #[error(
            "step {position} of {total}, {summary:?}, was not started: another machine this run \
             builds failed first, and a run starts nothing after a failure"
        )]
        Stopped {
            /// Which step, counting from one.
            position: usize,
            /// How many there are.
            total: usize,
            /// What it would have done, in the module's own words.
            summary: String,
        },

        /// A step took its image out of the build's custody (roadmap M0.266):
        /// its module made the record of what was done through the image its
        /// own, or put another tree in the place of the one it was handed.
        #[error(
            "the {module} module took the image out of the build's custody{}: it took the record \
             of what was done through it, or put another tree in the place of the one it was \
             handed. A step is held to what it declared by that record (Q-106), and the cache \
             keeps its layer by it, so the build takes it, once a step, and no module does",
            crate::plan::declared_as(declared.as_deref())
        )]
        Unrecorded {
            /// Which module.
            module: ModuleId,
            /// Where the configuration asked for the step.
            declared: Option<Box<Declared>>,
        },

        /// A module failed.
        #[error("step {position} of {total}, {summary:?}{}", crate::plan::declared_as(declared.as_deref()))]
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

        /// A declared action reads a download no pin names: the build resolves
        /// every download before a step runs, so a plan run without that is
        /// refused before its first step, not at the action.
        #[error(
            "the declared action of {module} reads the download {name}, which no pin names: the build \
             resolves every download -- as the lock list pins it, or fetched and pinned -- before \
             a step runs"
        )]
        Unpinned {
            /// The declaring module.
            module: ModuleId,
            /// The download, by its name.
            name: String,
        },

        /// A declared action that carries a legacy step's work as well --
        /// packages, downloads, a program's writes anywhere -- which no realiser
        /// does: refused before the first step, never run in part.
        #[error(
            "the declared action of {module} {carries} as well, which a legacy step does and no \
             realiser: a module's declared action is its resources alone (roadmap M15.79), and the \
             rest of its work is a step of its own"
        )]
        Mixed {
            /// The declaring module.
            module: ModuleId,
            /// What it carries, in words.
            carries: &'static str,
        },
    }
}

/// The legacy step's work a declared action carries as well, in words:
/// none for a legacy step, whose work it is, nor for a declared action
/// that is its resources alone.
fn legacy_work(step: &Step) -> Option<&'static str> {
    if !step.is_declared() {
        None
    } else if !step.installs.is_empty() {
        Some("installs packages")
    } else if !step.downloads.is_empty() {
        Some("downloads a file of its own")
    } else if matches!(step.writes, Some(Places::Everything)) {
        Some("runs a program that writes anywhere")
    } else {
        None
    }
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
    /// [`crate::miss::explain`] says the rest, by the record of the build
    /// before.
    pub outcomes: Vec<Outcome>,

    /// For every step of the plan, in its order, beside its outcome: what it
    /// cost ([`crate::accounting`]) where it ran -- what its programs spent
    /// of the processor and held of the memory, where the build could
    /// measure them -- and none where it came from the cache. Its time on
    /// the clock is its line's, which the record's `durations` keep by its
    /// key. Pushed with its outcome, so that neither is had without the
    /// other; the manifest keeps it beside the step's key.
    pub costs: Vec<Option<crate::accounting::Cost>>,

    /// For every step of the plan, in its order, beside its outcome: every
    /// recipe of the build facility it asked for, in the order it asked --
    /// what each makes, its key, and whether its result was served from the
    /// store or built, and why ([`crate::facility::Asked`]) -- none where it
    /// came from the cache, which asks for nothing. The manifest keeps them
    /// beside the step's key.
    pub recipes: Vec<Vec<crate::facility::Asked>>,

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

    /// How the image's base was laid, as the step that laid it noted it,
    /// whether it ran or came from the cache
    /// ([`atomos_modulekit::base::Laid`]): the build's record of its base,
    /// which its accounts and groups are held to
    /// ([`crate::derived::accounts`]). None where no step laid one; a later
    /// step's note stands in an earlier one's place.
    pub base: Option<atomos_modulekit::base::Laid>,

    /// The files of atomos's modules a step took over because the
    /// configuration said so (`replaces_atomos`, Q-099), whether a step ran
    /// or came from the cache, in the order they were taken: each a
    /// conflict the build says, held until acknowledged
    /// (`atomos_config::conflicts::of_the_build`, roadmap M3.169).
    pub taken_over: Vec<TakenOver>,

    /// What of the steps' cost could not be measured, and why
    /// ([`crate::accounting::Accounting::unmeasured`]): none where
    /// everything was.
    pub unmeasured: Option<crate::accounting::Unmeasured>,
}

impl Report {
    /// The paths `by_module` recorded as written by `step` of `module`,
    /// each file it took over from another module kept first
    /// ([`taken_over`]), asked before the paths become its own.
    fn written_by(
        &mut self,
        (step, module): (&Step, ModuleId),
        by_module: &BTreeSet<String>,
        written: &mut Written,
    ) {
        self.taken_over
            .extend(taken_over(step, module, by_module, written));
        written.wrote(module, by_module);
    }

    /// What a step noted, taken out of the image, after what the steps before
    /// it noted.
    ///
    /// # Errors
    ///
    /// [`Error::Unrecorded`]: the image is no longer in `record`'s custody,
    /// said of `step`, `module`'s.
    fn noted(
        &mut self,
        (image, record): (&mut Rootfs, &Record),
        (step, module): (&Step, ModuleId),
    ) -> Result<(), Error> {
        for built in record.take_built(image).map_err(unrecorded(step, module))? {
            self.built.retain(|noted| {
                (&noted.name, &noted.architecture) != (&built.name, &built.architecture)
            });
            self.built.push(built);
        }
        self.implied.extend(
            record
                .take_implied(image)
                .map_err(unrecorded(step, module))?,
        );
        if let Some(base) = record.take_base(image).map_err(unrecorded(step, module))? {
            self.base = Some(base);
        }
        Ok(())
    }

    /// A step whose result came from the cache: what its module wrote, and
    /// what it noted in the image. Its time is the one its line says, by its
    /// key (REQ-BUILD-17): a step from the cache runs no program, and costs
    /// nothing else.
    ///
    /// # Errors
    ///
    /// [`Error::Unrecorded`]: the image is no longer in `record`'s custody,
    /// said of `step`, `module`'s.
    fn restored(
        &mut self,
        (step, module): (&Step, ModuleId),
        by_module: BTreeSet<String>,
        held: (&mut Rootfs, &Record),
    ) -> Result<(), Error> {
        self.wrote.push(by_module);
        self.noted(held, (step, module))?;
        self.reused.push(step.summary.clone());
        self.outcomes.push(Outcome::FromTheCache);
        self.costs.push(None);
        self.recipes.push(Vec::new());
        Ok(())
    }

    /// A step that ran, for the reason `miss`, at the `cost` measured: what
    /// its module wrote, and the recipes it asked for.
    fn ran_step(
        &mut self,
        summary: &str,
        (miss, cost): (Miss, crate::accounting::Cost),
        (by_module, recipes): (BTreeSet<String>, Vec<crate::facility::Asked>),
    ) {
        self.ran.push(summary.to_owned());
        self.outcomes.push(Outcome::Ran(miss));
        self.costs.push(Some(cost));
        self.recipes.push(recipes);
        self.wrote.push(by_module);
    }

    /// What of `step` the cache could not write down, where `written` says
    /// it could not: among the build's warnings, never fatal.
    fn unkept(&mut self, step: &Step, written: Result<(), crate::store::Error>) {
        if let Err(error) = written {
            self.unstored.push(Unstored {
                summary: step.summary.clone(),
                why: error.to_string(),
            });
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
    /// [`BUILD`] where the build's own facility did.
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
    /// not pin for the image. Noted with the step's recipes, served or laid
    /// and why ([`crate::facility::Recipes::noted`]): a result the store
    /// keeps as it keeps theirs.
    fn kept_environment_in(
        &self,
        sandbox: &dyn Sandbox,
        (named, laying): (&[String], &[(ModuleId, [u8; 32])]),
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
        .map(|laid| {
            let made = laid.found.made();
            recipes.noted(crate::facility::Asked {
                what: laid.what,
                digest: laid.digest,
                found: laid.found,
            });
            (laid.root, made)
        })
        .map_err(|error| match error {
            crate::environment::Error::Unlaid(error) => error,
            other => refused(Refusal(atomos_error::said(&other))),
        })
    }
}

/// The name a refusal of the build's own facility carries, where no
/// module's step asked: the build's own.
const BUILD: ModuleId = ModuleId::new("build");

/// The build facility its programs run in: what the build gives a recipe,
/// and itself as the environment's sandbox -- the one a step that builds
/// from source is given, through the step's watched sandbox.
impl Facility for Supplied<'_> {
    fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
        self.recipes()?;
        let supplies = self.supplied()?;
        crate::facility::packages(supplies.catalogue, supplies.universe, names)
    }

    fn kept_environment(
        &self,
        environment: (&[String], &[(ModuleId, [u8; 32])]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        self.kept_environment_in(self, environment, lay)
    }

    fn source(
        &self,
        source: &atomos_recipe::source::Source,
        release: (&str, &atomos_recipe::value::Moment),
    ) -> Result<Vec<u8>, Refusal> {
        self.recipes()?.1.source(source, release)
    }

    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        self.made(BUILD, recipe, build)
    }

    fn keep_file(&self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), Refusal> {
        self.recipes()?.1.keep_file(sha256, bytes)
    }

    fn file(&self, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
        self.recipes().ok()?.1.file(sha256, size)
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        // The signing's phase on a command's timeline (roadmap M15.49).
        let _signing = atomos_journal::span!(Info, "sign");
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
        environment: (&[String], &[(ModuleId, [u8; 32])]),
        lay: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        self.supplied
            .kept_environment_in(Facility::environment(self), environment, lay)
    }

    fn source(
        &self,
        source: &atomos_recipe::source::Source,
        release: (&str, &atomos_recipe::value::Moment),
    ) -> Result<Vec<u8>, Refusal> {
        self.supplied.source(source, release)
    }

    fn recipe(
        &self,
        recipe: (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        // A refusal names the module whose step asked.
        self.supplied.made(self.module, recipe, build)
    }

    fn keep_file(&self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), Refusal> {
        self.supplied.keep_file(sha256, bytes)
    }

    fn file(&self, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
        self.supplied.file(sha256, size)
    }

    fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.supplied.sign_module(module)
    }

    /// What the facility's door builds in: never the step's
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

/// The bytes of the download `name`, pinned to `pin`, as the build gives
/// them ([`crate::download::Fetching::bytes`]) -- or, in a test's build
/// that gives nothing, as its sandbox does, held to the pin all the same:
/// asked with `laid`, as the one that lays them asks.
fn pinned_bytes(
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    (name, laid): (&str, Laid),
    pin: &Pin,
) -> Result<Vec<u8>, Refusal> {
    if let Some(fetching) = supplies.and_then(|supplies| supplies.downloads) {
        return fetching.bytes(pin);
    }
    let given = sandbox
        .downloads()
        .ok_or_else(|| {
            Refusal(format!(
                "this build gives no step a download, and this one asks for {name}"
            ))
        })?
        .downloaded(name, laid)?;
    crate::download::held(pin, given)
}

impl Watched<'_> {
    /// The step's download `name`: what its module wants, and its pin, as
    /// the plan pinned it, where the plan lays it as it is asked for: whole
    /// where `entry` is none, else its file `entry` as the step pins it --
    /// so that a module that hands the build a step of its own making is
    /// given no byte the plan does not lay, and the record names every one.
    fn pin_of(
        &self,
        name: &str,
        entry: Option<&atomos_modulekit::download::Entry>,
    ) -> Result<
        (
            &atomos_modulekit::download::Wanted,
            &atomos_modulekit::download::Pin,
        ),
        Refusal,
    > {
        let download = self
            .downloads
            .iter()
            .find(|download| download.wanted.name == name)
            .ok_or_else(|| {
                Refusal(format!(
                    "the step downloads nothing named {name}: what a step downloads it says \
                     (`Step::laying`), and it is given nothing else"
                ))
            })?;
        if !download
            .layings
            .iter()
            .any(|laying| laying.entry.as_ref() == entry)
        {
            return Err(Refusal(match entry {
                None => format!(
                    "the step lays no download {name} whole, only files of it \
                     (`Step::laying_entry`), and it is given nothing else"
                ),
                Some(entry) => format!(
                    "the step lays no file {} of its download {name} as it pins it \
                     (`Step::laying_entry`), and it is given nothing else",
                    entry.name
                ),
            }));
        }
        let pin = download.pin.as_ref().ok_or_else(|| {
            Refusal(format!(
                "the download {name} is pinned to no file: a build pins every download before it \
                 keys a step, and this step was planned without ({})",
                download.wanted.unresolved()
            ))
        })?;
        Ok((&download.wanted, pin))
    }

    /// The sandbox of a test's build, which gives its programs nothing:
    /// the downloads it gives.
    fn given(&self, name: &str) -> Result<&dyn Downloads, Refusal> {
        self.supplied.sandbox.downloads().ok_or_else(|| {
            Refusal(format!(
                "this build gives no step a download, and this one asks for {name}"
            ))
        })
    }

    /// What the build gives the step its downloads by, where it gives any.
    fn fetching(&self) -> Option<&crate::download::Fetching<'_>> {
        self.supplied
            .supplies
            .and_then(|supplies| supplies.downloads)
    }
}

impl Downloads for Watched<'_> {
    /// The step's download `name`, as the plan pinned it, from what the
    /// build gives ([`crate::download::Fetching::bytes`], or for one object
    /// of a Git repository [`crate::download::Fetching::object`]) -- or, in
    /// a test's build that gives nothing, from its sandbox, held to the
    /// pin.
    fn downloaded(&self, name: &str, laid: Laid) -> Result<Vec<u8>, Refusal> {
        let (wanted, pin) = self.pin_of(name, None)?;
        if let (Some(object), Some(fetching)) = (&wanted.git, self.fetching()) {
            return fetching.object(
                (wanted.template, object),
                (&pin.sha256, Some(pin.size)),
                pin.size,
            );
        }
        pinned_bytes(
            (self.supplied.sandbox, self.supplied.supplies),
            (name, laid),
            pin,
        )
    }

    /// `entry` of the step's download `name`, an archive, as the plan pinned
    /// it, read from what the build keeps ([`crate::download::Fetching::entry`])
    /// -- or, in a test's build that gives nothing, the file its sandbox
    /// gives for it, which stands in for the archive's reading.
    fn entry(
        &self,
        name: &str,
        entry: &atomos_modulekit::download::Entry,
        laid: Laid,
    ) -> Result<Vec<u8>, Refusal> {
        let (_, pin) = self.pin_of(name, Some(entry))?;
        if let Some(fetching) = self.fetching() {
            return fetching.entry(pin, entry);
        }
        self.given(name)?.entry(name, entry, laid)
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
    /// state where the grant gives them no moment of their own, and the
    /// places they write held to the step's room (Q-308, roadmap M24.72).
    fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
        self.lent(grant, |grant| self.sandbox.build(recipe, grant))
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
        event!(
            Debug,
            fields = &[
                (FETCHED, fetched.to_string().as_str()),
                (BYTES, bytes.to_string().as_str()),
                (POOLED, pooled.to_string().as_str()),
                (TOOK, format!("{took:.1?}").as_str()),
            ],
            PACKAGES_FETCHED
        );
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
        let _resolving = atomos_journal::span!(Info, "resolve");
        crate::resolve::root(self.supplied()?.universe, variant)
            .map_err(|error| Refusal(atomos_error::said(&error)))
    }

    fn resolve(&self, held: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
        let _resolving = atomos_journal::span!(Info, "resolve");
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
    (sources, declared): (&Sources, &[Resource]),
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    written: &Written,
) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let Planned { step, module, .. } = planned;
    let module = *module;
    // What was read before the step is nobody's step's.
    record
        .take_looked_at(image)
        .map_err(unrecorded(step, module))?;
    if step.is_declared() {
        // A declared action: its module's code declared it, the
        // realisers do it (roadmap M15.79).
        // Their file of a download's bytes they lay at its path, which the
        // build's record names as it names a download a module lays
        // ([`crate::build::downloaded`]); no other byte of one is theirs.
        let bytes = |name: &str, pin: &Pin| {
            let laid = Laid::realised(step, name).ok_or_else(|| {
                Refusal(format!(
                    "the step's resources lay no file of the download {name}, and its \
                     realisers are given only the bytes they lay"
                ))
            })?;
            pinned_bytes((sandbox, supplies), (name, laid), pin)
        };
        let given = crate::executor::Given {
            sources,
            pins: &|name: &str| step.pinned(name),
            bytes: &bytes,
            declared,
            source_date: supplies.and_then(|supplies| supplies.epoch),
        };
        crate::executor::realised(module, step.realises(), image, &given).map_err(|source| {
            Error::Step {
                position,
                total,
                summary: step.summary.clone(),
                declared: step.declared.clone().map(Box::new),
                source,
            }
        })?;
        return held_to_the_rules(step, module, (image, record), written, false);
    }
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
    // Ordering: Relaxed -- a mark that publishes no data; every store is on this thread, or on one
    // that borrowed `watched` and so ended before this read.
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
        // that says it takes this file over (Q-099) -- a file of the system,
        // which the build then says as a conflict ([`taken_over`]); one whose
        // path names no file of the system is written over like any other.
        if first == module || takes_over(step, path).is_some() {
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

/// The file of the system `step` says it takes over from whoever wrote it
/// (Q-099), where it says it takes the image's `path` over and the path
/// names a file of the system: never a take-over said of no object, which
/// the build could judge no conflict of.
fn takes_over(step: &Step, path: &str) -> Option<NormalPath> {
    step.takes_over
        .iter()
        .any(|taken| taken.trim_start_matches('/') == path)
        .then(|| NormalPath::read(&format!("/{path}")).ok())
        .flatten()
}

/// The files of other modules `step` of `module` took over, of the paths it
/// wrote itself (`by_module`), asked before they are recorded as its: each
/// a stand-down of atomos's module the configuration asked for, which the
/// build says as a conflict held until acknowledged (decision 0276, CD-F1
/// (a); roadmap M3.169).
fn taken_over(
    step: &Step,
    module: ModuleId,
    by_module: &BTreeSet<String>,
    written: &Written,
) -> Vec<TakenOver> {
    by_module
        .iter()
        .filter_map(|path| {
            let normal = takes_over(step, path)?;
            let first = written.guards(path).filter(|first| *first != module)?;
            Some(TakenOver {
                path: normal,
                writer: first.word().to_owned(),
                by: step
                    .declared
                    .as_ref()
                    .map(|declared| (declared.field.clone(), declared.at)),
            })
        })
        .collect()
}

/// What signs the result of a step of `module`: none for a module that signs
/// nothing; for one that does, the module certificate's digest, as the
/// build's signer answered it, so that a result is never served to a build
/// that signs with another key.
fn signed_by(
    module: &dyn atomos_modulekit::module::Module,
    supplies: Option<&Supplies<'_>>,
) -> Option<[u8; 32]> {
    supplies
        .and_then(|supplies| supplies.recipes)
        .filter(|_| module.signs_kernel_modules())
        .and_then(crate::facility::Recipes::signed_by)
}

/// What the result of a step is kept under besides its key, from one step
/// of a plan to the next.
#[derive(Default)]
struct Beyond {
    /// From the first step that installs packages on, a result depends on
    /// the archive as well as on its key: everything after it is built on
    /// whatever that step installed (Q-082).
    past_packages: bool,
    /// The key that signed what a step installed, by its certificate's
    /// digest as the build's signer answered it, from the first step
    /// that signs on: a result signed with one key, and every result made
    /// on a tree that holds what it signed, is never served to a build with
    /// another. The chain of keys is the plan's, which no signer is part
    /// of: without the signer from there on, a later step's result made
    /// over one key's signatures was served to a build of the other's.
    signed: Option<[u8; 32]>,
}

impl Beyond {
    /// Where the result of `planned`, a step of `module`, is kept, if
    /// anywhere, with what it is kept under besides its key taken up to it.
    fn stored(
        &mut self,
        cache: &Cache,
        planned: &Planned,
        module: &dyn atomos_modulekit::module::Module,
        supplies: Option<&Supplies<'_>>,
    ) -> Option<crate::keys::Key> {
        self.past_packages |= planned.installs;
        self.signed = self.signed.or_else(|| signed_by(module, supplies));
        cache
            .stored_under(&planned.key, self.past_packages)
            .map(|stored| match &self.signed {
                Some(key) => stored.beyond(key),
                None => stored,
            })
    }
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
    let mut beyond = Beyond::default();
    plan.steps
        .iter()
        .position(|planned| {
            let Some(implementation) = registry.get(planned.module) else {
                return true;
            };
            !beyond
                .stored(cache, planned, implementation, supplies)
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
        (
            cache,
            &crate::accounting::Accounting::of_the_clock_alone(UNACCOUNTED),
        ),
        &Silent,
    )
}

/// Why [`run`] measures nothing of its steps but their time on the clock:
/// it is the run of a test, which hands no sandbox the build's accounting.
const UNACCOUNTED: &str = "the steps were run without the build's accounting";

/// Why a step whose result did not come from `cache` ran, as far as the run
/// knows it (Q-312): the cache was not asked, a package step ran before it,
/// the archive's state was not known to key it by, or its result was not
/// kept.
fn why_it_ran(cache: &Cache, installed_afresh: bool, keyed: bool) -> Miss {
    if !cache.serves() {
        Miss::Unasked
    } else if installed_afresh {
        Miss::AfterPackages
    } else if keyed {
        Miss::Absent
    } else {
        Miss::ArchiveUnknown
    }
}

/// What the log says of the step at `position` of `total`, by its `summary`
/// and the `key` its result is kept under: taken from the cache where it
/// `ran` not, and otherwise how many paths it changed and whether its
/// result was kept. Worked out whether anybody listens: each is a line of
/// its own, and the log reads them only when it is asked to.
fn said_of_step(
    (position, total): (usize, usize),
    summary: &impl std::fmt::Debug,
    key: &impl std::fmt::Display,
    ran: Option<(usize, bool)>,
) {
    match ran {
        None => {
            event!(
                Info,
                &STEP_FROM_THE_CACHE,
                "step {position} of {total}, {summary:?}: from the cache"
            );
            event!(
                Debug,
                fields = &[
                    (POSITION, position.to_string().as_str()),
                    (KEY, key.to_string().as_str()),
                ],
                STEP_FOUND
            );
        }
        Some((paths, kept)) => {
            event!(
                Info,
                &STEP_RAN,
                "step {position} of {total}, {summary:?}: ran"
            );
            event!(
                Debug,
                fields = &[
                    (POSITION, position.to_string().as_str()),
                    (KEY, key.to_string().as_str()),
                    (PATHS, paths.to_string().as_str()),
                    (KEPT, kept.to_string().as_str()),
                ],
                STEP_CHANGED
            );
        }
    }
}

/// A step's result from `cache` under `stored`, put into `image` by
/// `restored` where it is `restoring`, with the run's note that it was
/// served ([`Cache::served_in_the_run`]) -- and the step's key held in the
/// run's share for this build first, whether its result is there or not
/// (D-20261229-1656): a test of the run that holds it is waited for, so
/// that the result it keeps is served rather than made twice. A result
/// found there once the key is held is put back with the key let go of
/// again: the tests behind the one that kept it are served side by side,
/// never one after another. The hold is let go of as it is dropped.
fn from_the_cache(
    cache: &Cache,
    (stored, restoring): (Option<&crate::keys::Key>, bool),
    image: &mut Rootfs,
    restored: impl Fn(&crate::keys::Key, &mut Rootfs) -> Result<Option<BTreeSet<String>>, Error>,
) -> Result<(Option<Served>, Option<atomos_cache::arriving::Lock>), Error> {
    let held = stored
        .and_then(|stored| cache.step_making(stored))
        .filter(|_| !(restoring && stored.is_some_and(|stored| cache.holds(stored))));
    let by_module = match stored.filter(|_| restoring) {
        Some(stored) => restored(stored, image)?,
        None => None,
    };
    let served = by_module
        .zip(stored)
        .map(|(by_module, stored)| (by_module, cache.served_in_the_run(stored)));
    Ok((served, held))
}

/// What a step served from the cache wrote itself, and whether the run's
/// note that it was served could be written.
type Served = (BTreeSet<String>, Result<(), crate::store::Error>);

/// Every resource the machine's modules declared, in the plan's order: what
/// an aggregate's owner composes, read by its realiser (roadmap M15.79).
///
/// # Errors
///
/// Before anything runs, a declared action that carries a legacy step's
/// work as well, or reads a download no pin names: the action holds its
/// bytes to the pin.
fn declared_resources(plan: &Plan) -> Result<Vec<Resource>, Error> {
    for planned in &plan.steps {
        if let Some(carries) = legacy_work(&planned.step) {
            return Err(Error::Mixed {
                module: planned.module,
                carries,
            });
        }
        if let Some(name) = planned
            .step
            .downloads_read()
            .into_iter()
            .find(|name| planned.step.pinned(name).is_none())
        {
            return Err(Error::Unpinned {
                module: planned.module,
                name,
            });
        }
    }
    Ok(plan
        .steps
        .iter()
        .flat_map(|planned| planned.step.realises().iter().cloned())
        .collect())
}

/// What a run starts from, checked before its first step: who may write
/// which path ([`who_writes_what`]), and the resources the plan's declared
/// actions realise ([`declared_resources`]). What was in the image before
/// the first step is nobody's work, so a step's changes start here, and the
/// record of them is the build's alone.
///
/// # Errors
///
/// As [`declared_resources`]: the image is left as it was.
fn started(
    plan: &Plan,
    registry: &Registry,
    image: &mut Rootfs,
) -> Result<(Written, Vec<Resource>, Record), Error> {
    let declared = declared_resources(plan)?;
    let record = image.recorded();
    Ok((who_writes_what(registry), declared, record))
}

/// Run every step of a plan, saying to `progress` as each begins and ends: by
/// its place in the plan, counting from nought -- and what each cost,
/// measured by `accounting`, which the sandbox moves the programs of the
/// step running into ([`crate::accounting`]).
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
    (cache, accounting): (&Cache, &crate::accounting::Accounting),
    progress: &dyn Progress,
) -> Result<Report, Error> {
    stepped(
        plan,
        registry,
        image,
        sources,
        (sandbox, supplies),
        (cache, accounting),
        (progress, None),
    )
}

/// One machine of a run that builds several at once ([`crate::actions`]):
/// its seat, and what each of its steps is expected to cost.
#[derive(Debug, Clone, Copy)]
pub struct Beside<'a> {
    /// Where the machine says its steps and asks for each one's turn.
    pub seat: &'a crate::actions::Seat<'a>,
    /// What each step of its plan is expected to cost.
    pub expected: &'a crate::actions::Expectations,
}

/// [`watched`], and for one machine of a run that builds several at once,
/// `beside` the others, whose actions [`said`] said to the run before the
/// first of them: each step taken in its turn -- run where the run's list
/// gives it to this machine, taken from the cache where another machine ran
/// it, and none started once a step anywhere in the run failed
/// ([`crate::actions`]).
///
/// # Errors
///
/// As [`run`], and [`Error::Stopped`] for the first step the run did not
/// start.
pub fn stepped(
    plan: &Plan,
    registry: &Registry,
    image: &mut Rootfs,
    sources: &Sources,
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    (cache, accounting): (&Cache, &crate::accounting::Accounting),
    (progress, beside): (&dyn Progress, Option<Beside<'_>>),
) -> Result<Report, Error> {
    let total = plan.len();
    let mut report = Report::default();

    let (mut written, declared, record) = started(plan, registry, image)?;

    // What a result is kept under besides its key.
    let mut beyond = Beyond::default();
    // Whether a step that installs packages has run rather than come from the
    // cache -- its result was gone, or could not be kept. From then on nothing
    // comes from the cache: a result is what a step changed on the tree it ran
    // on, and a package step that ran again ran against the archive as it is
    // now, so the tree after it is not the one the later results were made on.
    let mut installed_afresh = false;
    // The key of the step last held in the run's share ([`from_the_cache`]).
    let mut holding = None;
    for (index, planned) in plan.steps.iter().enumerate() {
        let position = index + 1;
        let Planned {
            step,
            module,
            key,
            // The chained key is what the cache keeps the result under; the
            // step's own is for comparing two plans.
            own: _,
            installs,
        } = planned;
        let module = *module;

        let Some(implementation) = registry.get(module) else {
            return Err(Error::Unknown {
                position,
                total,
                module,
            });
        };
        let stored = beyond.stored(cache, planned, implementation, supplies);

        // A result another machine made in this run on the same tree is
        // taken from the cache even after a package step of this machine's
        // ran afresh -- and where a package step had run afresh on that
        // machine's tree, this one's is that tree from here on.
        let (lease, landed) = turned(beside, index, (position, total, &step.summary))?;
        // Begun once it is its turn: the time a step waits for others' is
        // no time of its own, and its limit counts none of it.
        progress.began(index);
        let restored = |stored: &crate::keys::Key, image: &mut Rootfs| {
            cache
                .restore(stored, image)
                .map_err(|stopped| Error::Restore {
                    position,
                    total,
                    summary: step.summary.clone(),
                    declared: step.declared.clone().map(Box::new),
                    stopped,
                })
        };

        // Asked before the module is, because a step whose result is known is
        // a step whose module is never called at all. Held, where the run's
        // share holds steps, before the step before is let go of: hand over
        // hand, so that a test of the run behind this build waits at each
        // step this build runs, and is served it.
        let restoring = (stored.as_ref(), !installed_afresh || landed.is_some());
        let (from_the_cache, held) = from_the_cache(cache, restoring, image, restored)?;
        drop(std::mem::replace(&mut holding, held));
        if let Some((by_module, noted)) = from_the_cache {
            installed_afresh |= landed.unwrap_or(false);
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
            report.written_by((step, module), &by_module, &mut written);
            report.unkept(step, noted);
            said_of_step((position, total), &step.summary, key, None);
            report.restored((step, module), by_module, (image, &record))?;
            let key = key.to_string();
            progress.ended(index, Ended::FromTheCache { key });
            if let Some(lease) = lease {
                lease.ended(installed_afresh);
            }
            continue;
        }

        let miss = why_it_ran(cache, installed_afresh, stored.is_some());
        // Its programs, from here to its result kept, in a group of its own.
        let begun = accounting.begin();
        let (changed, by_module, references, recipes) = match ran_in_its_scope(
            implementation,
            planned,
            (position, total),
            (image, &record, (sources, &declared)),
            (sandbox, supplies),
            (cache, &written),
        ) {
            Ok(ran) => ran,
            Err(error) => {
                // Its group taken away whichever way it ended.
                let _failed = accounting.end(begun);
                return Err(error);
            }
        };
        installed_afresh |= *installs;
        report.written_by((step, module), &by_module, &mut written);
        let kept = stored.map_or(Err(crate::store::Error::Unstated), |stored| {
            let step = (step.summary.as_str(), module.to_string());
            let written = ((&changed, &by_module), &references);
            cache.keep(&stored, image, written, (step.0, &step.1))
        });
        // Kept with the step's layer first, so that a step from the cache
        // notes them again.
        report.noted((image, &record), (step, module))?;
        let cost = accounting.end(begun);
        said_of_step(
            (position, total),
            &step.summary,
            key,
            Some((changed.len(), kept.is_ok())),
        );
        // Not a warning in the log as well: the command says it once, last,
        // where it says the result's other warnings.
        report.unkept(step, kept);
        report.ran_step(&step.summary, (miss, cost), (by_module, recipes));
        let key = key.to_string();
        progress.ended(index, Ended::Ran { key });
        // Kept, or not: a machine waiting for it takes it from the cache
        // where it is there, and makes it where it is not.
        if let Some(lease) = lease {
            lease.ended(installed_afresh);
        }
    }
    report.unmeasured = accounting.unmeasured();
    Ok(report)
}

/// Every action of a machine that is one of several `beside` each other,
/// said to the run before the first of them ([`crate::actions::Said`]):
/// each step of `plan` by the key its result is kept and served under --
/// none where the cache will not serve it -- the steps before `first`,
/// which the cache holds, as nothing but their restoring; then each phase
/// of `after`, the image's actions, the machine's own, the one at `packed`
/// its packing, whose end lets its tree go; and the actions `aside` its
/// chain, each by its key and what it is expected to cost
/// ([`crate::actions::Said::beside`]).
///
/// What each is expected to cost is what it cost when it last ran, and a
/// step that runs a program at least its room, which its tmpfs holds in
/// memory (Q-308); the tree, what the build before held when it packed, or
/// where nothing says, every step's room together -- what they may write
/// at most.
pub fn said(
    beside: Beside<'_>,
    plan: &Plan,
    registry: &Registry,
    (cache, supplies): (&Cache, Option<&Supplies<'_>>),
    (first, after, packed): (usize, &[&str], Option<usize>),
    aside: Vec<(Option<String>, crate::actions::Expected)>,
) {
    let taken = (first, after, packed);
    let said = crate::actions::Said {
        beside: aside,
        ..saying(beside.expected, plan, registry, (cache, supplies), taken)
    };
    beside.seat.said(said);
}

/// What [`said`] says to the run, by what each action is `expected` to
/// cost.
#[must_use]
pub fn saying(
    expected: &crate::actions::Expectations,
    plan: &Plan,
    registry: &Registry,
    (cache, supplies): (&Cache, Option<&Supplies<'_>>),
    (first, after, packed): (usize, &[&str], Option<usize>),
) -> crate::actions::Said {
    let roomed = |planned: &Planned| {
        planned
            .step
            .room
            .map_or(0, atomos_modulekit::room::Room::bytes)
    };
    let mut beyond = Beyond::default();
    let steps = (plan.steps.iter().enumerate()).map(|(index, planned)| {
        // Under the key its result is kept and served under, as the run
        // takes it; none where the cache will not serve it.
        let stored = (registry.get(planned.module))
            .filter(|_| cache.serves())
            .and_then(|module| beyond.stored(cache, planned, module, supplies));
        let ran = expected.of(planned.module.word(), &planned.step.summary);
        let cost = if index < first {
            crate::actions::Expected {
                memory_bytes: 0,
                ..crate::actions::UNKNOWN
            }
        } else {
            crate::actions::Expected {
                memory_bytes: ran.memory_bytes.max(roomed(planned)),
                ..ran
            }
        };
        (stored.map(|stored| stored.to_string()), cost)
    });
    let image = (after.iter()).map(|phase| (None, expected.of_phase(phase)));
    let tree_bytes = (expected.tree_bytes())
        .unwrap_or_else(|| (plan.steps.iter()).map(roomed).fold(0, u64::saturating_add));
    crate::actions::Said {
        actions: steps.chain(image).collect(),
        tree_bytes,
        packed: packed.map(|at| plan.len() + at),
        beside: Vec::new(),
    }
}

/// The turn of the action at `index` -- `position` of `total`, by its
/// `summary` -- where the machine is one of several `beside` each other:
/// the lease of an action its own to run, or, where another machine ran it
/// and kept its result, whether a package step had run afresh on that
/// machine's tree ([`crate::actions::Turn::Landed`]); neither for a machine
/// built alone.
///
/// # Errors
///
/// [`Error::Stopped`], where a step anywhere in the run failed first.
pub fn turned<'a>(
    beside: Option<Beside<'a>>,
    index: usize,
    (position, total, summary): (usize, usize, &str),
) -> Result<(Option<crate::actions::Lease<'a>>, Option<bool>), Error> {
    match beside.map(|beside| beside.seat.turn(index)) {
        Some(crate::actions::Turn::Stopped) => Err(Error::Stopped {
            position,
            total,
            summary: summary.to_owned(),
        }),
        Some(crate::actions::Turn::Take(lease)) => Ok((Some(lease), None)),
        Some(crate::actions::Turn::Landed { afresh }) => Ok((None, Some(afresh))),
        None => Ok((None, None)),
    }
}

/// What a step that ran changed, what its module wrote itself, what it
/// used, and the recipes it asked for ([`ran_in_its_scope`]).
type Ran = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<atomos_cache::usage::Reference>,
    Vec<crate::facility::Asked>,
);

/// [`ran`], in a scope of the step's own: what the step uses while it runs
/// is what its result is made of, kept beside it so that it stays as long as
/// the result does -- noted through the step's own handle, given to it
/// alone, so that nothing another step uses at the same time joins it
/// ([`atomos_cache::usage`]); and the recipes it asks for noted in a list
/// of its own. Answers what it changed, what its module wrote itself, what
/// it used, and the recipes it asked for.
fn ran_in_its_scope(
    implementation: &dyn atomos_modulekit::module::Module,
    planned: &Planned,
    (position, total): (usize, usize),
    (image, record, given): (&mut Rootfs, &Record, (&Sources, &[Resource])),
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    (cache, written): (&Cache, &Written),
) -> Result<Ran, Error> {
    let scope = cache.scope();
    // Each store the step is given, noting through the step's handle: the
    // recipes' and the downloads' caches may be others than the run's.
    let (recipes, downloads) = (
        supplies.and_then(|supplies| supplies.recipes),
        supplies.and_then(|supplies| supplies.downloads),
    );
    let noting = (
        recipes.map(|recipes| recipes.cache.noting_through(scope.usage())),
        downloads.map(|downloads| downloads.cache.noting_through(scope.usage())),
    );
    let recipes = (recipes.zip(noting.0.as_ref())).map(|(recipes, cache)| recipes.noting_in(cache));
    let downloads =
        (downloads.zip(noting.1.as_ref())).map(|(downloads, cache)| downloads.noting_in(cache));
    let own = supplies.map(|supplies| Supplies {
        recipes: recipes.as_ref(),
        downloads: downloads.as_ref(),
        usage: scope.usage(),
        ..*supplies
    });
    let (changed, by_module) = ran(
        implementation,
        planned,
        (position, total),
        (image, record),
        given,
        (sandbox, own.as_ref()),
        written,
    )?;
    let asked = (recipes.as_ref()).map_or_default(crate::facility::Recipes::asked);
    Ok((changed, by_module, scope.ended(), asked))
}

#[cfg(test)]
mod tests;
