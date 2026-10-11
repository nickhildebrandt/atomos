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

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use atomos_modulekit::rootfs::Looked;
use atomos_modulekit::sandbox::Refusal;
use atomos_modulekit::step::Declared;
use atomos_modulekit::{Build, Places, Registry, Rootfs, Sandbox, Sources, Step, Written};

use crate::plan::{Plan, Planned};
use crate::progress::{Ended, Progress, Silent};
use crate::store::{Cache, Unstored};
use crate::upstream::Established;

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
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The steps that ran, in order.
    pub ran: Vec<String>,

    /// The steps that did not have to, because the cache had their result.
    pub reused: Vec<String>,

    /// For every step of the plan, in its order: whether its result came from
    /// the cache. What a manifest records beside each step's key (§13).
    pub from_cache: Vec<bool>,

    /// The steps whose result could not be kept, and why.
    ///
    /// Not a failure: a build that produced an image and could not write it
    /// down still produced the image. It is in the report because a build that
    /// silently caches nothing looks exactly like one that is slow for a
    /// reason nobody can see (§6a).
    pub unstored: Vec<Unstored>,
}

/// The sandbox, and whether a step used it: a step that ran a program can
/// have written anywhere, and has to have said so. Whether the sandbox is
/// ready is asked of the real one, before any step runs.
struct Watched<'a> {
    sandbox: &'a dyn Sandbox,
    used: AtomicBool,
    indexes: &'a Indexes<'a>,
}

/// What the steps of one build know about the package indexes apt keeps
/// between them (Q-117): whether one of them refreshed them, and the state of
/// the archive the build established, which they are held to.
struct Indexes<'a> {
    established: Option<&'a Established>,
    refreshed: AtomicBool,
}

impl Sandbox for Watched<'_> {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.used.store(true, Ordering::Relaxed);
        self.sandbox.run(image, commands, environment)
    }

    /// Refreshed by a step of this build, and the release files in them
    /// still the ones this build verified the archive's state from: the state
    /// found out once, rather than at every step that installs.
    fn indexes_current(&self) -> bool {
        let current = self.indexes.refreshed.load(Ordering::Relaxed)
            && self.indexes.established.is_some_and(|established| {
                self.sandbox
                    .kept_indexes()
                    .is_some_and(|lists| established.held_by(&lists))
            });
        let said = if current {
            "the ones this build refreshed, of the state it established: not refreshed again"
        } else {
            "not known to be of this build's state: refreshed"
        };
        tracing::debug!("the package indexes are {said}");
        current
    }

    fn indexes_refreshed(&self) {
        self.indexes.refreshed.store(true, Ordering::Relaxed);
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
    Written::expecting(registry.ordered().into_iter().flatten().flat_map(|module| {
        module
            .replaceable()
            .iter()
            .map(|path| ((*path).to_owned(), module.id()))
    }))
}

/// Run one step's module against the image, and hold the step to every rule
/// once it has: what it changed, and what its module wrote itself.
fn ran(
    implementation: &dyn atomos_modulekit::Module,
    planned: &Planned,
    (position, total): (usize, usize),
    image: &mut Rootfs,
    sources: &Sources,
    (sandbox, indexes): (&dyn Sandbox, &Indexes<'_>),
    written: &Written,
) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let Planned { step, module, .. } = planned;
    // What was read before the step is nobody's step's.
    image.take_looked_at();
    let watched = Watched {
        sandbox,
        used: AtomicBool::new(false),
        indexes,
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
    held_to_the_rules(
        step,
        module,
        image,
        written,
        watched.used.load(Ordering::Relaxed),
    )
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
    (sandbox, established): (&dyn Sandbox, Option<&Established>),
    cache: &Cache,
    progress: &dyn Progress,
) -> Result<Report, Error> {
    let total = plan.len();
    let mut report = Report::default();
    let indexes = Indexes {
        established,
        refreshed: AtomicBool::new(false),
    };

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
        let stored = cache.stored_under(key, past_packages);

        let Some(implementation) = registry.get(module) else {
            return Err(Error::Unknown {
                position,
                total,
                module,
            });
        };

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
            // Recorded as the step would have recorded it, so that whether a
            // second writer is refused does not depend on what was in the
            // cache: the layer marks which of its paths the module wrote
            // itself, whether or not the step also ran the sandbox.
            one_writer(step, module, &by_module, image, &written)?;
            written.wrote(module, &by_module);
            let summary = &step.summary;
            tracing::info!("step {position} of {total}, {summary:?}: from the cache");
            tracing::debug!("step {position}: {key}");
            report.reused.push(step.summary.clone());
            report.from_cache.push(true);
            progress.ended(index, Ended::FromTheCache);
            continue;
        }

        let started = std::time::Instant::now();
        let (changed, by_module) = ran(
            implementation,
            planned,
            (position, total),
            image,
            sources,
            (sandbox, &indexes),
            &written,
        )?;
        installed_afresh |= *installs;
        written.wrote(module, &by_module);
        let kept = stored.map_or_else(
            || {
                Err(
                    "it depends on the state of the archive, which this build could not learn \
                     (Q-079)"
                        .to_owned(),
                )
            },
            |stored| cache.keep(&stored, image, &changed, &by_module),
        );
        // Worked out whether anybody listens: each is a line of its own, and
        // the log reads them only when it is asked to.
        let (summary, took, paths) = (&step.summary, started.elapsed(), changed.len());
        let kept_or_not = if kept.is_ok() { "kept" } else { "not kept" };
        tracing::info!("step {position} of {total}, {summary:?}: ran in {took:.1?}");
        tracing::debug!("step {position}: {key}, {paths} path(s) changed, {kept_or_not}");
        // Not a warning in the log as well: the command says it once, last,
        // where it says the result's other warnings.
        if let Err(why) = kept {
            report.unstored.push(Unstored {
                summary: step.summary.clone(),
                why,
            });
        }
        report.ran.push(step.summary.clone());
        report.from_cache.push(false);
        progress.ended(index, Ended::Ran);
    }
    Ok(report)
}
