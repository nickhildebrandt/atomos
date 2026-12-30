// SPDX-License-Identifier: Apache-2.0

//! The plan: everything a build will do, worked out before it does any of it.
//!
//! Deriving the plan touches no filesystem, no network and no sandbox. It is a
//! pure function of the parsed configuration and the set of registered
//! modules, which is what lets a build be printed, compared and reasoned about
//! without running it — and what makes "the same configuration produces the
//! same plan" a property rather than a hope (§13).
//!
//! Auxiliary inputs are the one thing a plan needs from the machine, and they
//! are asked for **separately and explicitly**. A step that reads a file has to
//! say so, because without it the step would cache on the file's *name* and
//! editing the file would leave the build serving the old contents.
//!
//! Generated material — the public half of a key this build made
//! ([`crate::material`]) — is the second input beside the configuration, and it
//! is handed to the modules for the same reason: what a module takes from it
//! ends up in a step, and therefore in that step's key.
//!
//! The files steps download from publishers that sign nothing are the third
//! ([`crate::download`]): what a module wants is in its step from the start,
//! unresolved, and the file the build pinned for it is recorded in the step
//! before it is keyed. A plan derived with none pinned -- what `atomos
//! validate` derives, fetching nothing -- keys each step on the address its
//! module wrote, the same in every month.

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::identifiers::Kept;
use atomos_composition::realisers::Realisers;
use atomos_config::expectations::Claimed;
use atomos_config::schema::Config;
use atomos_cryptography::digest::content;
use atomos_gettext::Message;
use atomos_journal::entry::FieldName;
use atomos_modulekit::declare::{self, Fact, Facts, Screen};
use atomos_modulekit::download::{Pin, Wanted};
use atomos_modulekit::instances::Instances;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Asking, Error as ModuleError, Module, ModuleId};
use atomos_modulekit::proofs::Kept;
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modulekit::sources::{self, Kind, Need, Source, Sources};
use atomos_modulekit::step::{Declared, Step};
use atomos_objects::{PackageName, ProjectPath};
use atomos_tree_digest::{Body, Entry, Tree};

use crate::download::Asked;
use crate::keys::{AuxInput, Key};
use crate::order::Node;

/// The debug line of every module asked for its steps: how many
/// ([`MODULES`]), for which machine ([`MACHINE`]).
pub const MODULES_ASKED: &str = "the modules asked for their steps";

/// The debug line of a step planned: its position
/// ([`POSITION`](crate::build::POSITION)), its module ([`MODULE`]), its
/// summary ([`SUMMARY`]) and its key ([`KEY`](crate::run::KEY)).
const STEP_PLANNED: &str = "a step planned";

/// How many modules a line tells of.
const MODULES: FieldName = FieldName::new("ATOMOS_MODULES");

/// The machine a configuration describes, by its name.
pub const MACHINE: FieldName = FieldName::new("ATOMOS_MACHINE");

/// A module, by its identifier.
const MODULE: FieldName = FieldName::new("ATOMOS_MODULE");

/// A step's summary.
const SUMMARY: FieldName = FieldName::new("ATOMOS_STEP_SUMMARY");

/// One step, with everything decided about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// What to do.
    pub step: Step,
    /// The module that will do it.
    pub module: ModuleId,
    /// Where its result is stored.
    pub key: Key,
    /// The key of the step alone, as if it were the first: its module's
    /// epoch, the step and what it reads, without the steps it is built on.
    /// Where two plans' keys of one step differ, this says whether the step
    /// itself changed or only what it is built on (`atomos diff`).
    pub own: Key,
    /// Whether the module can install packages, which decides whether this
    /// step's result depends on the state of the archive as well (Q-079).
    pub installs: bool,
}

/// Everything a build will do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The steps, in the order they run.
    pub steps: Vec<Planned>,
}

impl Plan {
    /// How many steps there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Whether the configuration asks for nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Every download a step of the plan wants -- a legacy step's, or one
    /// a declared action's resources name -- each name once and by name,
    /// with the first step that wants it ([`crate::download`]).
    #[must_use]
    pub fn downloads(&self) -> Vec<(Asked<'_>, &Planned)> {
        let mut wanted: BTreeMap<&str, (Asked<'_>, &Planned)> = BTreeMap::new();
        for planned in &self.steps {
            for download in &planned.step.downloads {
                wanted
                    .entry(download.wanted.name)
                    .or_insert((Asked::Wanted(&download.wanted), planned));
            }
            for download in planned.step.realised_downloads() {
                wanted
                    .entry(download.name.text())
                    .or_insert((Asked::Declared(download), planned));
            }
        }
        wanted.into_values().collect()
    }

    /// Whether any step can install packages, which is what makes the state of
    /// the archive worth asking for (Q-079). A configuration that installs
    /// nothing never asks.
    #[must_use]
    pub fn installs(&self) -> bool {
        self.steps.iter().any(|step| step.installs)
    }

    /// The key of the last step, which names the finished tree.
    ///
    /// A plan with no steps is the empty tree unchanged, so its key is the
    /// root — the same answer, arrived at by doing nothing.
    #[must_use]
    pub fn result(&self) -> Key {
        self.steps.last().map_or_else(Key::root, |step| step.key)
    }
}

/// What can go wrong before anything is built.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A module cannot serve this configuration.
    #[error("planning")]
    Module(#[from] atomos_modulekit::module::Error),

    /// Two steps that are the same work under the same name.
    ///
    /// Not an error about the cache — an error about the plan. Two identical
    /// steps mean the second does nothing, and a build that silently does
    /// nothing twice is one whose log does not describe it (§6a).
    #[error(
        "planning: {module} asks for the same work twice: {summary:?}{}. \
         The second would do nothing, and a plan that lists it says otherwise",
        declared_as(.declared.as_ref())
    )]
    Duplicate {
        /// Which module.
        module: ModuleId,
        /// What it asked for twice.
        summary: String,
        /// Where the configuration asked for it the second time.
        declared: Option<Declared>,
    },

    /// Steps that wait for each other in circles: declarations that cannot
    /// all hold (Q-106).
    #[error(
        "planning: these steps wait for each other, and no order satisfies them: {}. A step's \
         declared reads or writes are wrong, or a module's `after` contradicts what its steps \
         touch -- nothing in the plan is guessed to break a circle",
        waiting(.circles)
    )]
    Contradiction {
        /// Each circle by its shortest way round: each step on it, the
        /// step it waits for, and why.
        circles: Vec<Vec<(String, String, String)>>,
    },

    /// A step wants a download no build could pin, or one name for two
    /// files ([`crate::download`]).
    #[error(
        "planning: {module} wants the download {name:?}, {why}{}",
        declared_as(.declared.as_ref())
    )]
    Download {
        /// Which module.
        module: ModuleId,
        /// The download, by its name.
        name: String,
        /// What is wrong with it.
        why: String,
        /// Where the configuration asked for the step.
        declared: Option<Declared>,
    },

    /// A step that runs programs in the build sandbox, and says nothing of
    /// how much they may write (Q-308): one that installs packages, or one
    /// of a module that builds from source.
    #[error(
        "planning: {module}'s step {summary:?}{} runs programs in the build sandbox and does \
         not say how much they may write: every step that runs one declares its room \
         (`Step::bounded`, Q-308), as it declares its limit",
        declared_as(.declared.as_ref())
    )]
    Roomless {
        /// Which module.
        module: ModuleId,
        /// The step.
        summary: String,
        /// Where the configuration asked for it.
        declared: Option<Declared>,
    },

    /// A module whose declared action and one of its legacy steps write
    /// one place (roadmap M3.207): the two halves of a module that declares
    /// part of its work never write what the other writes, so that neither
    /// overwrites the other's unseen.
    #[error(
        "planning: {module}'s declared action and its step {step:?} both write {place}: the two \
         halves of a module never write one place"
    )]
    Overlap {
        /// Which module.
        module: ModuleId,
        /// The legacy step, by its summary.
        step: String,
        /// Where the two meet.
        place: String,
    },

    /// A module declares a resource no realiser of the build makes
    /// (`atomos_composition::realisers::Realisers::built`) -- of a kind none
    /// makes, or of a form its kind's realiser does not make -- refused
    /// before anything is built rather than when its action runs.
    #[error("planning: {module} declares {resource}, which no realiser makes yet: {why}")]
    Unrealised {
        /// Which module.
        module: ModuleId,
        /// The resource, as its canonical term.
        resource: String,
        /// Why, as the realisers say it.
        why: String,
    },

    /// Something a step says it reads could not be read.
    #[error("planning: {name:?}, which a step reads{}", declared_as(.declared.as_ref()))]
    Unreadable {
        /// The path as the configuration wrote it.
        name: String,
        /// Where the configuration named it.
        declared: Option<Declared>,
        /// What the tree said.
        #[source]
        source: Box<sources::Error>,
    },

    /// A step reads something nobody gathered.
    ///
    /// Only possible if the plan was derived from a different set of sources
    /// than the one [`Answers::gather`] saw — and keying the step as if it read nothing
    /// is exactly the defect auxiliary inputs exist to prevent, so it is said
    /// rather than papered over.
    #[error(
        "planning: {module} reads {name:?} and nothing gathered it. The plan and the sources it \
         was derived from do not match"
    )]
    Ungathered {
        /// Which module.
        module: ModuleId,
        /// What it says it reads.
        name: String,
    },

    /// Answers of one registry derived with another: a module of the
    /// registry the plan is derived with that was never asked, or one that
    /// was asked and that registry does not have.
    ///
    /// Only possible where a caller hands [`Answers::derive`] a registry other
    /// than the one [`Answers::of`] asked -- and a module whose steps are taken
    /// as none because nobody asked it is a plan that leaves its work out
    /// unsaid, so it is said rather than papered over.
    #[error(
        "planning: the modules asked for their steps and the registry the plan is derived with \
         part at {module}. The plan and the answers it was derived from are of two registries"
    )]
    Unasked {
        /// The first module the two part at.
        module: ModuleId,
    },

    /// Answers planned against one generated material derived with
    /// auxiliary inputs holding another.
    ///
    /// Only possible where a caller hands [`Answers::derive`] auxiliary
    /// inputs other than the ones [`Answers::gather`] made of them -- and a
    /// step keyed as if it were planned against material it was not planned
    /// against is two builds of two keys served one step, the cache defect
    /// generated material reaches the keys to prevent (decision 0013), so it
    /// is said rather than papered over.
    #[error(
        "planning: the modules were asked for their steps against other generated material than \
         the plan is derived with. The plan and the answers it was derived from are of two builds"
    )]
    Ungenerated,
}

/// Everything a plan needs that the configuration does not contain.
///
/// Two kinds of thing, and they are one type because they are one idea: what
/// comes from outside and must therefore reach a step's key. The digests of
/// what steps read, and the public halves of what this build generated
/// ([`crate::material`]).
///
/// Gathered by the caller with [`Answers::gather`], because reading files is the
/// caller's business and not the planner's: [`derive()`] takes this and touches
/// no filesystem, so the same configuration and the same auxiliary inputs
/// produce the same plan anywhere (§13).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Auxiliary {
    /// What each thing a step reads contains, by what the step declared: the
    /// name **and** what kind of thing it is, because one directory read with
    /// its dot files and without them is two different inputs.
    read: BTreeMap<Need, [u8; 32]>,
    /// What the build generated, as much of it as a module may see.
    generated: Generated,
    /// The file each download is pinned to, by its name: none before the
    /// build resolved them, and none for a plan that fetches nothing.
    pins: BTreeMap<String, Pin>,
    /// The lock list's pins as the build starts, by the download's name: a
    /// fact a module declares from before the build resolved its downloads
    /// ([`Auxiliary::locked`]); each resolved pin takes its place.
    locked: BTreeMap<String, Pin>,
    /// The lock list's identities of the image's packages, by name, as
    /// `<name>_<version>_<architecture>`.
    identities: BTreeMap<PackageName, String>,
    /// Each file of the project a module read as it declared, with its
    /// SHA-256 ([`Answers::gather`]); a file that is not there is not.
    project: BTreeMap<ProjectPath, [u8; 32]>,
    /// The identifiers the lock list keeps for the image's accounts and
    /// groups, as the build starts.
    kept: Kept,
}

impl Auxiliary {
    /// Nothing read and nothing generated.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Nothing read, and this generated.
    #[must_use]
    pub fn generating(generated: Generated) -> Self {
        Self {
            generated,
            ..Self::default()
        }
    }

    /// The same, with the facts the lock list of `locking` gives a module
    /// that declares (roadmap M3.137): every download's pin, by its name,
    /// the identity of each package it pins for the image, and the
    /// identifiers it keeps for the image's accounts and groups. Nothing
    /// for a build that takes no lock list.
    #[must_use]
    pub fn locked(mut self, locking: Option<&crate::lock::Locking>) -> Self {
        let Some(locking) = locking else {
            return self;
        };
        self.locked = locking
            .lock
            .downloads()
            .iter()
            .map(|download| (download.name.clone(), download.pin.clone()))
            .collect();
        self.identities = locking
            .lock
            .pinned_for(&locking.image)
            .flat_map(|pinned| {
                PackageName::read(&pinned.name).map(|package| {
                    let identity =
                        format!("{}_{}_{}", pinned.name, pinned.version, pinned.architecture);
                    (package, identity)
                })
            })
            .collect();
        self.kept = locking.lock.ids_of(&locking.image);
        self
    }

    /// Record what something a step reads contains.
    pub fn insert(&mut self, need: Need, digest: [u8; 32]) {
        self.read.insert(need, digest);
    }

    /// Record the file the download `name` is pinned to: every step that
    /// downloads it is keyed with it.
    pub fn pin(&mut self, name: &str, pin: Pin) {
        self.pins.insert(name.to_owned(), pin);
    }

    /// What something a step reads contains, if it was gathered.
    #[must_use]
    pub fn digest(&self, need: &Need) -> Option<[u8; 32]> {
        self.read.get(need).copied()
    }

    /// What the build generated, which the modules plan against.
    #[must_use]
    pub fn generated(&self) -> &Generated {
        &self.generated
    }

    /// How many things steps read were gathered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read.len()
    }

    /// Whether anything a step reads was gathered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read.is_empty()
    }
}

/// A step of [`Answers`] on its way into the plan: its module,
/// what was worked out of the module, and its place among the module's
/// steps.
struct Candidate<'r> {
    /// The module whose step it is.
    module: &'r dyn Module,
    /// What was worked out of the module.
    derived: Derived,
    /// Its place among the module's steps.
    index: usize,
    /// The step, pinned to the files its downloads are pinned to.
    step: Step,
}

/// Circles of steps, as a message says them: each circle's waits in turn,
/// the circles one after another.
fn waiting(circles: &[Vec<(String, String, String)>]) -> String {
    circles
        .iter()
        .map(|circle| {
            circle
                .iter()
                .map(|(step, earlier, because)| {
                    format!("{step} waits for {earlier}, because {because}")
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .collect::<Vec<_>>()
        .join(" -- and in another circle, ")
}

/// Where the configuration asked for a step, as the part of a message that
/// says so -- or nothing, for work every image gets.
pub(crate) fn declared_as(declared: Option<&Declared>) -> String {
    declared.map_or_else(String::new, |declared| format!(", declared as {declared}"))
}

/// What every module of a registry answers one configuration, planned
/// against one generated material: its steps, each module asked once
/// ([`Answers::of`]). Everything planned of the
/// configuration is read from these answers -- its modules
/// ([`Answers::modules`]), what its steps read ([`Answers::gather`]), its
/// plan ([`Answers::derive`]), and the plan again once its downloads are
/// pinned -- and no module is asked a second time for its legacy steps:
/// asking is pure, so a second asking says what the first said, and asking
/// the firewall proves its ruleset, the most of what planning a machine
/// costs. What the modules declare is composed of the facts each of those
/// knows (`facts`), the files of the project and the pins among them.
#[derive(Debug, Clone)]
pub struct Answers {
    /// The configuration asked.
    config: Config,
    /// What the modules were planned against.
    generated: Generated,
    /// Each module of the registry, in its order, with the steps it plans:
    /// none for a module that plans none.
    steps: Vec<(ModuleId, Vec<Step>)>,
}

impl Answers {
    /// Ask every module of `registry` for its steps for the configuration
    /// of `asking`, planned against `generated`, in the registry's order:
    /// once, each handed `asking` -- the configuration's one derivation of
    /// its claims, and the proofs its command keeps.
    ///
    /// # Errors
    ///
    /// [`Error::Module`], the first module in the registry's order that
    /// refuses the configuration.
    pub fn of(
        asking: &Asking<'_>,
        registry: &Registry,
        generated: &Generated,
    ) -> Result<Self, Error> {
        let mut answers = Vec::with_capacity(registry.len());
        for module in registry.ordered() {
            answers.push((module.id(), legacy_steps(module, asking, generated)?));
        }
        atomos_journal::event!(
            Debug,
            fields = &[
                (MODULES, answers.len().to_string().as_str()),
                (MACHINE, asking.claimed().name.value.to_string().as_str()),
            ],
            MODULES_ASKED
        );
        Ok(Self {
            config: Config::clone(asking.claimed()),
            generated: generated.clone(),
            steps: answers,
        })
    }

    /// Every module that plans a legacy step.
    fn legacy(&self) -> BTreeSet<ModuleId> {
        self.steps
            .iter()
            .filter(|(_, steps)| !steps.is_empty())
            .map(|(id, _)| *id)
            .collect()
    }

    /// The configuration's modules (Q-464): every module that plans a step
    /// of it, or declares a resource or an expectation of it
    /// ([`declare::selected`]), and every module those need on their
    /// machine, each pulled one with the chain of needs that brought it
    /// ([`Registry::instances`], the one computation of them) -- the modules
    /// of the steps [`Self::derive`] plans. Which modules declare is asked
    /// of what the configuration and the generated material say alone, as
    /// a project's every machine is had without building or gathering for
    /// any (`Registry::in_project`).
    ///
    /// # Errors
    ///
    /// [`Error`], where a module refuses to say what it declares, as
    /// [`Self::derive`] would.
    pub fn modules(&self, registry: &Registry) -> Result<Instances, Error> {
        let planning = self.legacy();
        let declaring = declare::selected(
            registry,
            &self.config,
            &facts(&self.config, &Auxiliary::generating(self.generated.clone())),
        )?;
        Ok(registry.instances(|id| planning.contains(&id) || declaring.contains(&id)))
    }

    /// Read everything the steps say they read, and digest it: each
    /// [`Need`] the steps declare read **once**, however many steps name it.
    /// A module that declares does so from the facts the engine records
    /// first: the lock list of `locking`'s pins and identities, where the
    /// build takes one ([`Auxiliary::locked`]), and every file of the
    /// project it reads as it declares, which are kept in what this answers
    /// for [`Self::derive`].
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`], naming the path as the configuration wrote it.
    /// The check step resolves every path a configuration names, so a
    /// failure here is almost always a file that moved since. What the
    /// declared actions are refused for, as [`Self::derive`].
    pub fn gather(
        &self,
        registry: &Registry,
        sources: &Sources,
        locking: Option<&crate::lock::Locking>,
    ) -> Result<Auxiliary, Error> {
        let legacy = self.legacy();
        let known = projected(
            &self.config,
            registry,
            sources,
            (
                Auxiliary::generating(self.generated.clone()).locked(locking),
                &legacy,
            ),
        )?;
        let actions = declared_actions(&self.config, registry, &known, &legacy)?;
        // Each need with where the first step that names it was asked for, so
        // that a file that cannot be read is pointed at in the configuration.
        let mut wanted: BTreeMap<&Need, Option<&Declared>> = BTreeMap::new();
        for step in self
            .steps
            .iter()
            .flat_map(|(_, steps)| steps)
            .chain(actions.values())
        {
            for need in &step.needs {
                wanted.entry(need).or_insert(step.declared.as_ref());
            }
        }

        let mut out = known;
        for (need, declared) in wanted {
            let digest = fingerprint(sources, need).map_err(|source| Error::Unreadable {
                name: need.name.clone(),
                declared: declared.cloned(),
                source: Box::new(source),
            })?;
            out.insert(need.clone(), digest);
        }
        Ok(out)
    }
}

/// A digest of what a need refers to: the content digest of the tree it
/// names ([`atomos_tree_digest`], roadmap M15.77), a single file being the
/// tree of that file alone.
///
/// The tree is read in the normal form a copy of it has, and nothing
/// more: every name, every link's target and every file's content, a
/// file's mode as Git's one bit gives it ([`sources::file_mode`]) and a
/// directory's as every copy makes it, each root's at time zero -- so that
/// the key is the same whatever umask and whatever clock the project was
/// checked out under (CONTRIBUTING §13).
fn fingerprint(sources: &Sources, need: &Need) -> Result<[u8; 32], sources::Error> {
    let tree = match need.kind {
        Kind::File => Tree::new(entry(&sources.read(&need.name)?)),
        Kind::Tree { dot_files } => {
            let mut tree = Tree::new(entry(&sources.tree_root(&need.name)?));
            for (relative, source) in sources.walk(&need.name, dot_files)? {
                tree.insert(relative, entry(&source));
            }
            tree
        }
    };
    Ok(tree.digest())
}

/// One entry of a source tree, as a copy of it lays it.
fn entry(source: &Source) -> Entry {
    match source {
        Source::File {
            contents,
            executable,
        } => Entry::new(Body::bytes(contents), sources::file_mode(*executable)),
        Source::Directory => Entry::new(Body::Directory, sources::directory_mode(None)),
        Source::Symlink { target } => Entry::link(target.as_bytes()),
    }
}

/// Each download `step` of `module` wants, held to what a download is and
/// taken into `downloads` -- each name with what wanted it first, since one
/// name is one file.
fn wanted_once(
    downloads: &mut BTreeMap<&'static str, (Wanted, ModuleId)>,
    module: ModuleId,
    step: &Step,
) -> Result<(), Error> {
    for wanted in step.downloads.iter().map(|download| download.wanted) {
        let flaw = match (wanted.checked(), downloads.get(wanted.name)) {
            (Err(flaw), _) => Some(format!("which is {}", atomos_error::said(&flaw))),
            (Ok(()), Some((first, by))) if *first != wanted => Some(format!(
                "which {by} wants as well, at {} of at most {} bytes: one name is one file",
                first.template, first.most
            )),
            (Ok(()), _) => None,
        };
        if let Some(why) = flaw {
            return Err(Error::Download {
                module,
                name: wanted.name.to_owned(),
                why,
                declared: step.declared.clone(),
            });
        }
        downloads.entry(wanted.name).or_insert((wanted, module));
    }
    Ok(())
}

/// A step that runs programs in the build sandbox, held to having said how
/// much they may write (Q-308): one that installs packages -- by name, or
/// as the root is laid, writing anything dpkg writes -- or one its module
/// builds from source at. Any other step that runs one without is refused
/// when it does, by the sandbox; these are the ones a plan knows of before
/// anything runs.
fn roomed(module: &dyn atomos_modulekit::module::Module, step: &Step) -> Result<(), Error> {
    let runs = !step.installs.is_empty()
        || step.writes == Some(atomos_modulekit::effects::Places::Everything)
        || module.builds_from_source(step);
    if runs && step.room.is_none() {
        return Err(Error::Roomless {
            module: module.id(),
            summary: step.summary.clone(),
            declared: step.declared.clone(),
        });
    }
    Ok(())
}

/// Hold the declared actions' downloads apart from what the legacy steps
/// want (`wanted`, by name): one name is one file, and a name both
/// declared and wanted is refused, naming the declaring module.
fn wanted_apart(
    wanted: &BTreeMap<&'static str, (Wanted, ModuleId)>,
    actions: &BTreeMap<ModuleId, Step>,
) -> Result<(), Error> {
    for (module, step) in actions {
        if let Some((name, (first, by))) = step
            .realised_downloads()
            .find_map(|download| wanted.get_key_value(download.name.text()))
        {
            return Err(Error::Download {
                module: *module,
                name: (*name).to_owned(),
                why: format!(
                    "which {by} wants as well, at {}: one name is one file",
                    first.template
                ),
                declared: None,
            });
        }
    }
    Ok(())
}

/// What the engine knows before it plans, as a module declares from it
/// ([`Facts`]): what the build generated, what the machine's screen shows
/// ([`Screen::of`]), the project's files the modules read, the lock list's
/// identities, the identifiers it keeps and its pins -- each as the build
/// resolved it, where it has.
fn facts(config: &Config, aux: &Auxiliary) -> Facts {
    let mut facts = Facts::new(aux.generated().clone())
        .with_screen(Screen::of(config))
        .with_kept(aux.kept.clone());
    for (path, digest) in &aux.project {
        facts = facts.with_project(path.clone(), *digest);
    }
    for (package, identity) in &aux.identities {
        facts = facts.with_identity(package.clone(), identity.clone());
    }
    for (name, pin) in aux.locked.iter().chain(&aux.pins) {
        facts = facts.with_pin(name.clone(), pin.clone());
    }
    facts
}

/// What the modules of `config`'s machine declare from what `aux` knows:
/// every module that declares or plans legacy steps (`legacy`), closed
/// under their needs on the machine, asked once ([`declare::compose`]).
fn finished(
    config: &Config,
    registry: &Registry,
    aux: &Auxiliary,
    legacy: &BTreeSet<ModuleId>,
) -> Result<declare::Finished, Error> {
    let facts = facts(config, aux);
    let selected = declare::selected(registry, config, &facts)?;
    let instances = registry.instances(|id| selected.contains(&id) || legacy.contains(&id));
    declare::compose(registry, &instances, config, &facts).map_err(Into::into)
}

/// `aux` with every file of the project the modules read as they declare,
/// each with its SHA-256 (a file that is not there, without): the modules
/// asked again with what they read until they read no file more, so that
/// a module never declares as if a file it reads were absent.
///
/// # Errors
///
/// [`Error::Unreadable`] for a file that is there and cannot be read; a
/// module's refusal, as [`Answers::derive`].
fn projected(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    (mut aux, legacy): (Auxiliary, &BTreeSet<ModuleId>),
) -> Result<Auxiliary, Error> {
    let mut asked = BTreeSet::new();
    loop {
        let read: BTreeSet<ProjectPath> = finished(config, registry, &aux, legacy)?
            .facts_read()
            .filter_map(|fact| match fact {
                Fact::Project(path) if !asked.contains(path) => Some(path.clone()),
                _ => None,
            })
            .collect();
        if read.is_empty() {
            return Ok(aux);
        }
        for path in read {
            match sources.read(path.text()) {
                Ok(Source::File { contents, .. }) => {
                    aux.project.insert(path.clone(), content(&contents));
                }
                Ok(Source::Directory | Source::Symlink { .. }) => {}
                Err(sources::Error::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(Error::Unreadable {
                        name: path.text().to_owned(),
                        declared: None,
                        source: Box::new(source),
                    });
                }
            }
            asked.insert(path);
        }
    }
}

/// The declared actions of `config`'s machine (roadmap M15.79): every
/// module the configuration asks for by declaring ([`declare::selected`])
/// or by planning legacy steps (`legacy`), closed under their needs on the
/// machine ([`Registry::instances`]), asked once ([`declare::compose`]),
/// and its resources made into one action per module that realises any
/// ([`Step::realising`]), its downloads pinned as `aux` pins them.
///
/// # Errors
///
/// A module's [`ModuleError`]; [`Error::Unrealised`] for a resource no
/// realiser makes, of its kind or its form; [`Error::Download`] for a download's name
/// declared at two addresses, or read by a file and declared nowhere.
fn declared_actions(
    config: &Config,
    registry: &Registry,
    aux: &Auxiliary,
    legacy: &BTreeSet<ModuleId>,
) -> Result<BTreeMap<ModuleId, Step>, Error> {
    let finished = finished(config, registry, aux, legacy)?;
    let realisers = Realisers::built();
    let mut actions = BTreeMap::new();
    for (module, resources) in finished.actions() {
        if let Some((resource, refusal)) = resources
            .iter()
            .find_map(|resource| Some((resource, realisers.unmade(resource)?)))
        {
            return Err(Error::Unrealised {
                module,
                resource: resource.canonical(),
                why: atomos_error::said(&refusal),
            });
        }
        let mut step = Step::realising(module, resources);
        for (name, pin) in &aux.pins {
            step.pin(name, pin);
        }
        actions.insert(module, step);
    }
    downloads_once(&actions)?;
    Ok(actions)
}

/// Hold the declared actions' downloads to one name, one file: a name
/// declared twice otherwise -- at two addresses, or reviewed as two files
/// -- is refused, and so is a file of a download's bytes no module declares
/// with its address -- each at the plan, naming the module, rather than at
/// the run.
fn downloads_once(actions: &BTreeMap<ModuleId, Step>) -> Result<(), Error> {
    let mut declared: BTreeMap<&str, (&atomos_composition::resource::Download, ModuleId)> =
        BTreeMap::new();
    for (module, step) in actions {
        for download in step.realised_downloads() {
            let name = download.name.text();
            match declared.get(name) {
                Some((first, by)) if *first != download => {
                    return Err(Error::Download {
                        module: *module,
                        name: name.to_owned(),
                        why: format!(
                            "which {by} declares as well, as {}: one name is one file",
                            atomos_composition::Resource::Download((*first).clone()).canonical()
                        ),
                        declared: None,
                    });
                }
                _ => {
                    declared.insert(name, (download, *module));
                }
            }
        }
    }
    for (module, step) in actions {
        if let Some(name) = step
            .downloads_read()
            .into_iter()
            .find(|name| !declared.contains_key(name.as_str()))
        {
            return Err(Error::Download {
                module: *module,
                name,
                why: "which a file reads, but no module declares with its address".to_owned(),
                declared: None,
            });
        }
    }
    Ok(())
}

/// A count of the plan's steps.
const STEPS: Message = Message::counted("%s step", "%s steps");

/// Work out everything the build of `config` will do: every module asked
/// for its steps ([`Answers::of`]), planned against what `aux` holds as
/// generated, and the plan derived of the answers ([`Answers::derive`]) --
/// asking anew each time it is called, as a command of its own: the claims
/// derived of a copy of `config`, and no proof kept before. A caller that
/// needs more of the answers than one plan -- what the steps read, the
/// modules, the plan again with its downloads pinned -- asks once and reads
/// each of [`Answers`].
///
/// # Errors
///
/// [`Error`], naming the module involved.
pub fn derive(config: &Config, registry: &Registry, aux: &Auxiliary) -> Result<Plan, Error> {
    let claimed = Claimed::new(config.clone());
    Answers::of(
        &Asking::new(&claimed, &Kept::new()),
        registry,
        aux.generated(),
    )?
    .derive(registry, aux)
}

impl Answers {
    /// Work out everything the build will do, of these answers.
    ///
    /// The order the steps run in is worked out from what each reads and
    /// writes (decision 0022); the key of each is then chained onto the one
    /// before it, in that order, with what `aux` gathered of what it reads
    /// and the files its downloads are pinned to.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the module involved; [`Error::Unasked`] for a
    /// registry other than the one asked, and [`Error::Ungenerated`] for
    /// auxiliary inputs holding other generated material than the answers
    /// were planned against.
    pub fn derive(&self, registry: &Registry, aux: &Auxiliary) -> Result<Plan, Error> {
        if aux.generated() != &self.generated {
            return Err(Error::Ungenerated);
        }
        let candidates = self.candidates(registry, aux)?;
        let nodes: Vec<Node<'_>> = candidates
            .iter()
            .map(
                |Candidate {
                     module,
                     index,
                     step,
                     ..
                 }| Node {
                    module: module.id(),
                    index: *index,
                    summary: &step.summary,
                    reads: step.read_set(),
                    writes: step.write_set(),
                    takes_over: &step.takes_over,
                    declared: step.declared.is_some(),
                },
            )
            .collect();
        let after = |module: ModuleId| registry.before(module);
        let order =
            crate::order::order(&nodes, &after).map_err(|contradiction| Error::Contradiction {
                circles: contradiction
                    .circles
                    .into_iter()
                    .map(|circle| {
                        circle
                            .into_iter()
                            .map(|(step, earlier, because)| (step, earlier, because.to_string()))
                            .collect()
                    })
                    .collect(),
            })?;

        let mut steps = Vec::with_capacity(order.len());
        let mut key = Key::root();
        for position in order {
            let Candidate {
                module,
                derived,
                step,
                ..
            } = &candidates[position];
            // What a step reads is part of what it is, so a step whose sources
            // were never gathered cannot be keyed -- and a step keyed as if it
            // read nothing is the cache defect this exists to prevent.
            let mut inputs = Vec::with_capacity(step.needs.len());
            for need in &step.needs {
                let Some(digest) = aux.digest(need) else {
                    return Err(Error::Ungathered {
                        module: module.id(),
                        name: need.name.clone(),
                    });
                };
                inputs.push(AuxInput {
                    name: need.name.clone(),
                    digest,
                });
            }
            key = crate::keys::derive(key, &derived.epoch, step, &inputs);
            let own = crate::keys::derive(Key::root(), &derived.epoch, step, &inputs);
            let (planned, id, summary) = (steps.len() + 1, module.id(), &step.summary);
            atomos_journal::event!(
                Debug,
                fields = &[
                    (crate::build::POSITION, planned.to_string().as_str()),
                    (MODULE, id.to_string().as_str()),
                    (SUMMARY, format!("{summary:?}").as_str()),
                    (crate::run::KEY, key.to_string().as_str()),
                ],
                STEP_PLANNED
            );
            steps.push(Planned {
                module: module.id(),
                step: step.clone(),
                key,
                own,
                installs: derived.installs,
            });
        }
        let everything = &atomos_modulekit::effects::Places::Everything;
        let programs = steps
            .iter()
            .filter(|planned| planned.step.write_set() == everything)
            .count();
        let count = steps.len();
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::PLAN_COUNTED,
            "the plan: {}, {programs} of them running a program",
            STEPS.english_counted(count as u64)
        );
        Ok(Plan { steps })
    }

    /// Every step of the answers, in the registry's order, each with its
    /// module, what was worked out of it and its place among the module's
    /// steps -- held to having said its room ([`roomed`]), to what a
    /// download is ([`wanted_once`]) and to being asked for once, and
    /// pinned to the files `aux` pins its downloads to -- and then the
    /// declared actions beside them, each its module's one, of what `aux`
    /// knows (roadmap M15.79).
    ///
    /// # Errors
    ///
    /// [`Error::Unasked`], where `registry` is not the one asked; and
    /// [`Error::Roomless`], [`Error::Download`] and [`Error::Duplicate`];
    /// what the declared actions are refused for ([`declared_actions`]).
    fn candidates<'r>(
        &self,
        registry: &'r Registry,
        aux: &Auxiliary,
    ) -> Result<Vec<Candidate<'r>>, Error> {
        let mut candidates = Vec::new();
        let mut seen: BTreeMap<ModuleId, Vec<Vec<u8>>> = BTreeMap::new();
        // In the registry's order, which it was refused without: every `after`
        // list names a module that is there, and the lists go round nowhere.
        // Each download's name with what wants it first: one name is one file.
        let mut downloads: BTreeMap<&'static str, (Wanted, ModuleId)> = BTreeMap::new();
        let mut answers = self.steps.iter();
        for (module, derived) in registry.derived() {
            // The answers are the registry's own, module by module, or the
            // plan is derived of what nobody asked.
            let Some((_, steps)) = answers.next().filter(|(id, _)| *id == module.id()) else {
                return Err(Error::Unasked {
                    module: module.id(),
                });
            };
            for (index, step) in steps.iter().enumerate() {
                let mut step = step.clone();
                roomed(module, &step)?;
                wanted_once(&mut downloads, module.id(), &step)?;
                for (name, pin) in &aux.pins {
                    step.pin(name, pin);
                }
                let canonical = step.canonical();
                let previous = seen.entry(module.id()).or_default();
                if previous.contains(&canonical) {
                    return Err(Error::Duplicate {
                        module: module.id(),
                        summary: step.summary.clone(),
                        declared: step.declared.clone(),
                    });
                }
                previous.push(canonical);
                candidates.push(Candidate {
                    module,
                    derived,
                    index,
                    step,
                });
            }
        }
        if let Some((module, _)) = answers.next() {
            return Err(Error::Unasked { module: *module });
        }
        // Every module that plans a legacy step, and then the declared
        // actions beside them, each its module's one (roadmap M15.79).
        let mut actions = declared_actions(&self.config, registry, aux, &self.legacy())?;
        wanted_apart(&downloads, &actions)?;
        apart(&candidates, &actions)?;
        for (module, derived) in registry.derived() {
            if let Some(step) = actions.remove(&module.id()) {
                candidates.push(Candidate {
                    module,
                    derived,
                    index: 0,
                    step,
                });
            }
        }
        Ok(candidates)
    }
}

/// Hold each module's declared action apart from its own legacy steps
/// (roadmap M3.207, the coordinator's ruling of 2026-12-30): a module may
/// declare part of its work -- its legacy part its accounts and groups
/// ([`atomos_modulekit::module::Legacy::declare`]) -- while its steps do
/// the rest, a road that ends when it declares whole (roadmap M15.79),
/// and the two halves never write one place.
///
/// # Errors
///
/// [`Error::Overlap`] for the first legacy step that writes what its
/// module's declared action writes.
fn apart(candidates: &[Candidate<'_>], actions: &BTreeMap<ModuleId, Step>) -> Result<(), Error> {
    for candidate in candidates {
        let module = candidate.module.id();
        let Some(action) = actions.get(&module) else {
            continue;
        };
        let (writes, declared) = (candidate.step.write_set(), action.write_set());
        if writes.meets(declared) {
            return Err(Error::Overlap {
                module,
                step: candidate.step.summary.clone(),
                place: writes.where_it_meets(declared),
            });
        }
    }
    Ok(())
}

/// The legacy steps `module` plans for the configuration `asking` asks
/// ([`Legacy::steps_asked`]): none, for a module that plans none
/// ([`Module::legacy`]).
///
/// [`Legacy::steps_asked`]: atomos_modulekit::module::Legacy::steps_asked
fn legacy_steps(
    module: &dyn Module,
    asking: &Asking<'_>,
    generated: &Generated,
) -> Result<Vec<Step>, ModuleError> {
    module.legacy().map_or_else(
        || Ok(Vec::new()),
        |legacy| legacy.steps_asked(asking, generated),
    )
}

/// The steps one module contributes.
#[must_use]
pub fn steps_of(plan: &Plan, module: ModuleId) -> Vec<&Planned> {
    plan.steps
        .iter()
        .filter(|planned| planned.module == module)
        .collect()
}
