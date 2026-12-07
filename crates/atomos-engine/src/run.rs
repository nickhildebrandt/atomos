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

use atomos_modulekit::images::{Images, NoImages};
use atomos_modulekit::rootfs::Looked;
use atomos_modulekit::sandbox::{Refusal, Wanted};
use atomos_modulekit::step::Declared;
use atomos_modulekit::{Build, Places, Registry, Rootfs, Sandbox, Sources, Step, Written};

use crate::index::Catalogue;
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

    /// A file a step's programs installed is not what its package says
    /// (M15.6).
    #[error(
        "step {position} of {total}, {summary:?}{}, installed files that are not as their \
         packages say: {}. The sandbox keeps owners as data and answers the programs' questions \
         about them (decision 0050); a file unlike its package is an answer that was wrong, or a \
         maintainer script that changed its own file without dpkg-statoverride, and either way \
         the image is not the system the packages describe",
        crate::plan::declared_as(.declared.as_deref()),
        crate::integrity::said(.unlike)
    )]
    UnlikeTheirPackages {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it was doing, in the module's own words.
        summary: String,
        /// Where the configuration asked for it (§6).
        declared: Option<Box<Declared>>,
        /// Each file, its package, and what is not as it says.
        unlike: Vec<crate::integrity::Unlike>,
    },

    /// A package in the cache could not be read to hold a step's files to.
    #[error(
        "step {position} of {total}, {summary:?}{}: its files could not be held to their \
         packages, since {why}",
        crate::plan::declared_as(.declared.as_deref())
    )]
    PackageUnread {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it was doing, in the module's own words.
        summary: String,
        /// Where the configuration asked for it (§6).
        declared: Option<Box<Declared>>,
        /// Which package, and what reading it said.
        why: String,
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
}

/// What a build gives its steps' programs in place of a network (§15.5): the
/// packages the indexes it verified name, by where each file is, and a way to
/// fetch one -- given where and how large, answering the bytes.
pub struct Supplies<'a> {
    /// What the indexes this build verified say of each package.
    pub catalogue: &'a Catalogue,
    /// Fetch a file of at most this many bytes.
    pub fetch: &'a Download<'a>,
    /// The container images the steps write, each asked what it names
    /// (Q-142); none for a plan that writes none.
    pub images: Option<&'a crate::images::Fetching<'a>>,
    /// What the steps build, and the runtimes they are built on (Q-252);
    /// none for a plan that builds nothing.
    pub builds: Option<&'a dyn atomos_modulekit::builds::Builds>,
}

/// Fetching a file given where it is and how large it is at most: its bytes,
/// or why not.
pub type Download<'a> = dyn Fn(&str, u64) -> Result<Vec<u8>, String> + Sync + 'a;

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
struct Watched<'a> {
    supplied: Supplied<'a>,
    used: AtomicBool,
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

    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        self.supplied.fetch(wanted)
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.supplied.running(with);
    }
}

impl Sandbox for Supplied<'_> {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.sandbox.run(image, commands, environment)
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        self.sandbox.ask(image, command, environment)
    }

    /// The sandbox's own, which is where [`Supplied::fetch`] puts what it
    /// fetches.
    fn kept_packages(&self) -> Option<std::path::PathBuf> {
        self.sandbox.kept_packages()
    }

    /// Each file fetched where the programs look for it, if it is not there
    /// already: only a file an index this build verified names, by its
    /// address, and held to the hash that index names -- what apt would have
    /// checked, checked before apt sees it.
    fn fetch(&self, wanted: &[Wanted]) -> Result<(), Refusal> {
        if wanted.is_empty() {
            return Ok(());
        }
        let refused = |why: String| Refusal(why);
        let supplies = self.supplies.ok_or_else(|| {
            refused(
                "the programs want packages, and this build read no index of the archive to \
                 fetch them from: they reach no network themselves (§15.5)"
                    .to_owned(),
            )
        })?;
        let archives = self
            .sandbox
            .kept_packages()
            .ok_or_else(|| refused("this sandbox keeps no packages to fetch into".to_owned()))?
            .join("archives");
        std::fs::create_dir_all(&archives)
            .map_err(|error| refused(format!("{}: {error}", archives.display())))?;
        for one in wanted {
            let url = unquoted(&one.url)
                .ok_or_else(|| refused(format!("{} is not an address", one.url)))?;
            let entry = supplies.catalogue.at(&url).ok_or_else(|| {
                refused(format!(
                    "the programs want {url}, which no index this build verified names"
                ))
            })?;
            let target = archives.join(&one.file);
            if std::fs::read(&target).is_ok_and(|kept| crate::index::sha256(&kept) == entry.sha256)
            {
                // Used now, so the last of them to go when the cache is full
                // (Q-213); a package that cannot be marked is still there.
                let _ = std::fs::File::open(&target)
                    .and_then(|kept| kept.set_modified(std::time::SystemTime::now()));
                continue;
            }
            let bytes = (supplies.fetch)(&url, one.size).map_err(refused)?;
            if bytes.len() as u64 != one.size || crate::index::sha256(&bytes) != entry.sha256 {
                return Err(refused(format!(
                    "{url} is not the file the index this build verified names"
                )));
            }
            let fresh = archives.join(format!(".{}.atomos", one.file));
            std::fs::write(&fresh, &bytes)
                .and_then(|()| std::fs::rename(&fresh, &target))
                .map_err(|error| refused(format!("{}: {error}", target.display())))?;
            tracing::debug!("fetched {url}: {} bytes", bytes.len());
        }
        Ok(())
    }

    fn running(&self, with: &mut dyn FnMut(&[u32])) {
        self.sandbox.running(with);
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
    (sandbox, supplies): (&dyn Sandbox, Option<&Supplies<'_>>),
    written: &Written,
) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let Planned { step, module, .. } = planned;
    // What was read before the step is nobody's step's.
    image.take_looked_at();
    // The packages the step was given, for what it changes of them to be held
    // to after it: only where its programs install from a cache.
    let given = sandbox
        .kept_packages()
        .map(|_| crate::integrity::installed(image));
    let watched = Watched {
        supplied: Supplied { sandbox, supplies },
        used: AtomicBool::new(false),
    };
    let images: &dyn Images = match supplies.and_then(|supplies| supplies.images) {
        Some(fetching) => fetching,
        None => &NoImages,
    };
    let builds: &dyn atomos_modulekit::builds::Builds =
        match supplies.and_then(|supplies| supplies.builds) {
            Some(builds) => builds,
            None => &atomos_modulekit::builds::NoBuilds,
        };
    let mut build = Build {
        image,
        sources,
        sandbox: &watched,
        written,
        images,
        builds,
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
    let ran_a_program = watched.used.load(Ordering::Relaxed);
    let (changed, by_module) = held_to_the_rules(step, module, image, written, ran_a_program)?;
    // What the programs changed, held to the packages it is in (M15.6): not
    // what the module wrote itself, which is no package's.
    if ran_a_program
        && let Some(packages) = sandbox.kept_packages()
        && let Some(given) = &given
    {
        let by_programs: BTreeSet<String> = changed.difference(&by_module).cloned().collect();
        let declared = || step.declared.clone().map(Box::new);
        let unlike = crate::integrity::held_to_their_packages(
            image,
            &packages.join("archives"),
            &by_programs,
            given,
            supplies.map(|supplies| supplies.catalogue),
        )
        .map_err(|why| Error::PackageUnread {
            position,
            total,
            summary: step.summary.clone(),
            declared: declared(),
            why,
        })?;
        if !unlike.is_empty() {
            return Err(Error::UnlikeTheirPackages {
                position,
                total,
                summary: step.summary.clone(),
                declared: declared(),
                unlike,
            });
        }
    }
    Ok((changed, by_module))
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
    // What the container images the steps so far write name: from the first
    // such step on, a result is kept under it as well as its key, so what
    // was built on an image is built again when its tag moves (Q-260).
    let mut pulled = Pulled::Nothing;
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
        pulled = pulled.after(step, supplies);
        let stored = pulled.stored_under(cache, key, past_packages);

        let Some(implementation) = registry.get(module) else {
            return Err(Error::Unknown {
                position,
                total,
                module,
            });
        };

        // Asked before the module is, because a step whose result is known is
        // a step whose module is never called at all.
        let restored =
            match &stored {
                Some(stored) if !installed_afresh => cache
                    .of(step)
                    .restore(stored, image)
                    .map_err(|stopped| Error::Restore {
                        position,
                        total,
                        summary: step.summary.clone(),
                        declared: step.declared.clone().map(Box::new),
                        stopped,
                    })?,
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
            (sandbox, supplies),
            &written,
        )?;
        installed_afresh |= *installs;
        written.wrote(module, &by_module);
        let kept = stored.map_or_else(
            || Err(pulled.why_not_kept().to_owned()),
            |stored| cache.of(step).keep(&stored, image, &changed, &by_module),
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
        report.wrote.push(by_module);
        progress.ended(index, Ended::Ran);
    }
    Ok(report)
}

/// What the container images the steps so far write name.
#[derive(Debug, Clone, Copy)]
enum Pulled {
    /// No step so far writes one.
    Nothing,
    /// Every one of them, asked, folded into one state.
    Named([u8; 32]),
    /// A step writes one this build did not ask about: nothing from it on is
    /// kept or served, as a step whose archive is unknown is not.
    Unasked,
}

impl Pulled {
    /// After a step: carried, or with what the images it writes name.
    fn after(self, step: &Step, supplies: Option<&Supplies<'_>>) -> Self {
        if step.pulls.is_empty() {
            return self;
        }
        self.and(
            supplies
                .and_then(|supplies| supplies.images)
                .and_then(|images| images.state(&step.pulls)),
        )
    }

    /// Where a step's result is kept, given this: under its key -- carrying
    /// what its images name -- and the archive's state from the first package
    /// step on; nowhere where an image it is built on was not asked about.
    fn stored_under(
        self,
        cache: &Cache,
        key: &crate::keys::Key,
        past_packages: bool,
    ) -> Option<crate::keys::Key> {
        match self {
            Self::Nothing => cache.stored_under(key, past_packages),
            Self::Named(state) => cache.stored_under(&key.beyond(&state), past_packages),
            Self::Unasked => None,
        }
    }

    /// Why a result is kept nowhere.
    fn why_not_kept(self) -> &'static str {
        match self {
            Self::Unasked => {
                "it is built on a container image this build did not ask what it names (Q-260)"
            }
            Self::Nothing | Self::Named(_) => {
                "it depends on the state of the archive, which this build could not learn (Q-079)"
            }
        }
    }

    /// With what one more step's images name, or with not knowing it.
    fn and(self, named: Option<[u8; 32]>) -> Self {
        match (self, named) {
            (Self::Unasked, _) | (_, None) => Self::Unasked,
            (Self::Nothing, Some(state)) => Self::Named(state),
            (Self::Named(before), Some(state)) => {
                Self::Named(crate::keys::digest(&[before, state].concat()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! What a build gives its steps' programs in place of a network (§15.5).

    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_modulekit::sandbox::{Refusal, Wanted};
    use atomos_modulekit::{Rootfs, Sandbox};

    use super::{Pulled, Supplied, Supplies, Watched, unquoted};
    use crate::index::{Catalogue, sha256};

    /// A sandbox that answers every question with the question, and keeps
    /// the programs it was asked to run.
    #[derive(Default)]
    struct Answering {
        ran: Mutex<Vec<Vec<String>>>,
    }

    impl Sandbox for Answering {
        fn run(
            &self,
            _: &mut Rootfs,
            commands: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            self.ran
                .lock()
                .expect("held by nobody")
                .extend(commands.iter().cloned());
            Ok(())
        }
        fn ask(
            &self,
            _: &mut Rootfs,
            command: &[String],
            _: &BTreeMap<String, String>,
        ) -> Result<Vec<u8>, Refusal> {
            Ok(format!("asked {}", command.join(" ")).into_bytes())
        }
        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            with(&[41, 42]);
        }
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

    #[test]
    fn what_the_steps_images_name_is_carried_and_not_knowing_it_too() {
        // A step that writes no image changes nothing; one whose images were
        // asked about carries what they name into every step after it; one
        // whose were not leaves nothing after it that can be kept.
        let (one, other) = ([1; 32], [2; 32]);
        let Pulled::Named(first) = Pulled::Nothing.and(Some(one)) else {
            panic!("named");
        };
        assert_eq!(first, one);
        let Pulled::Named(both) = Pulled::Named(one).and(Some(other)) else {
            panic!("named");
        };
        let Pulled::Named(swapped) = Pulled::Named(other).and(Some(one)) else {
            panic!("named");
        };
        assert_ne!(both, one);
        assert_ne!(both, swapped, "the order of the steps counts");
        assert!(matches!(Pulled::Named(one).and(None), Pulled::Unasked));
        assert!(matches!(Pulled::Unasked.and(Some(one)), Pulled::Unasked));
    }

    /// A sandbox that runs nothing and keeps its packages in a directory.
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
    }

    const DEB: &[u8] = b"a package";

    fn directory(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("atomos-fetch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("archives")).expect("a directory");
        path
    }

    fn catalogue() -> Catalogue {
        Catalogue::of(
            &format!(
                "libc6\t2.41-12+deb13u4\tamd64\t{}\tpool/main/g/glibc/libc6_2.41-12+deb13u4_amd64.deb\t0\t0\t\n",
                sha256(DEB)
            ),
            "http://archive/debian",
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
        let at = directory("once");
        let catalogue = catalogue();
        let asked = Mutex::new(Vec::new());
        let fetch = |url: &str, most: u64| -> Result<Vec<u8>, String> {
            asked
                .lock()
                .expect("held by nobody")
                .push((url.to_owned(), most));
            Ok(DEB.to_vec())
        };
        let supplies = Supplies {
            catalogue: &catalogue,
            fetch: &fetch,
            images: None,
            builds: None,
        };
        let keeping = Keeping(at.clone());
        let watched = Supplied {
            sandbox: &keeping,
            supplies: Some(&supplies),
        };
        // Where the sandbox keeps them, which is where they are fetched to.
        assert_eq!(watched.kept_packages(), Some(at.clone()));
        watched.fetch(&[wanted()]).expect("fetched");
        assert_eq!(
            std::fs::read(at.join("archives/libc6_2.41-12+deb13u4_amd64.deb")).expect("there"),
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
        // What it holds, for whoever looks at it in a log: the catalogue.
        assert!(format!("{watched:?}").contains("catalogue"), "{watched:?}");
        let _ = std::fs::remove_dir_all(at);
    }

    #[test]
    fn nothing_but_the_file_a_verified_index_names_is_handed_to_the_programs() {
        let at = directory("refused");
        let catalogue = catalogue();
        let keeping = Keeping(at.clone());
        let refused = |fetched: &'static [u8], wanted: Wanted| {
            let fetch = move |_: &str, _: u64| -> Result<Vec<u8>, String> { Ok(fetched.to_vec()) };
            let supplies = Supplies {
                catalogue: &catalogue,
                fetch: &fetch,
                images: None,
                builds: None,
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
        let _ = std::fs::remove_dir_all(at);
    }

    #[test]
    fn a_fetch_with_nowhere_to_put_the_file_or_no_address_is_refused_and_says_why() {
        use std::os::unix::fs::PermissionsExt;
        let catalogue = catalogue();
        let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Ok(DEB.to_vec()) };
        let supplies = Supplies {
            catalogue: &catalogue,
            fetch: &fetch,
            images: None,
            builds: None,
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
        // Where the packages would go is a file.
        let at = directory("nowhere");
        std::fs::remove_dir(at.join("archives")).expect("emptied");
        std::fs::write(at.join("archives"), b"").expect("a file in its place");
        let said = refused(&Keeping(at.clone()), wanted());
        assert!(said.contains("archives: "), "{said}");
        std::fs::remove_file(at.join("archives")).expect("taken away");
        std::fs::create_dir(at.join("archives")).expect("a directory again");
        // An address apt could not have meant.
        let broken = Wanted {
            url: "http://archive/debian/%zz".to_owned(),
            ..wanted()
        };
        let said = refused(&Keeping(at.clone()), broken);
        assert!(said.contains("is not an address"), "{said}");
        // A directory nothing may be written into: the file it would have
        // been is named.
        let archives = at.join("archives");
        std::fs::set_permissions(&archives, std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let said = refused(&Keeping(at.clone()), wanted());
        std::fs::set_permissions(&archives, std::fs::Permissions::from_mode(0o700))
            .expect("open again");
        assert!(said.contains("libc6_2.41-12+deb13u4_amd64.deb: "), "{said}");
        let _ = std::fs::remove_dir_all(at);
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

#[cfg(test)]
mod held_to_their_packages {
    //! A step's programs are held to the packages they installed (M15.6).
    //!
    //! After a step that ran a program, every path the programs changed that
    //! a package dpkg lists installed is held to that package's `.deb` in
    //! the package cache, itself held to the SHA-256 a verified index gives:
    //! as packaged, the step stands; a mode the package does not give stops
    //! the build and names the file. The cache is open to the programs, so a
    //! `.deb` they took away or replaced stops it too, rather than leaving
    //! the files unasked or held to a record of their own. A package the
    //! step was given, from the base image, is passed over; what the module
    //! wrote itself is no package's, and is not asked.

    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use atomos_modulekit::rootfs::{Entry, Owner};
    use atomos_modulekit::sandbox::Refusal;
    use atomos_modulekit::{Build, Module, Registry, Rootfs, Sandbox, Sources, Step};

    use super::{Error, Report, Supplies};
    use crate::index::{Catalogue, sha256};

    /// The package's program, which the sandbox installs.
    const PROGRAM: &str = "/usr/bin/demo";

    /// The package `demo` 1:1.0, whose program is root's and 0755.
    fn deb() -> Vec<u8> {
        crate::deb::tests::package(&[
            ("./", b'5', 0o755, ("root", "root"), b""),
            ("./usr/bin/", b'5', 0o755, ("root", "root"), b""),
            ("./usr/bin/demo", b'0', 0o755, ("root", "root"), b"#!"),
        ])
    }

    /// apt's name for it in the cache.
    const FILE: &str = "demo_1%3a1.0_all.deb";

    /// What the step's programs do besides installing `demo`.
    #[derive(Clone, Copy)]
    enum Also {
        Nothing,
        /// Take its `.deb` out of the cache.
        Remove,
        /// Put another file in its place there.
        Replace,
    }

    /// dpkg's record of `demo` installed.
    const STATUS: &[u8] =
        b"Package: demo\nStatus: install ok installed\nArchitecture: all\nVersion: 1:1.0\n\n";

    /// A sandbox whose program installs `demo` as dpkg would -- its status,
    /// its list, its program, of the mode given -- and keeps its packages
    /// in a directory of its own.
    struct Installing {
        mode: u32,
        also: Also,
        packages: PathBuf,
    }

    impl Sandbox for Installing {
        fn run(
            &self,
            image: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            let wrote = |error: atomos_modulekit::rootfs::PathError| Refusal(error.to_string());
            // What the programs change is theirs, not the module's.
            let before = image.by_modules().clone();
            image
                .write("/var/lib/dpkg/status", STATUS, 0o644)
                .map_err(wrote)?;
            image
                .write(
                    "/var/lib/dpkg/info/demo.list",
                    format!("/.\n/usr/bin\n{PROGRAM}\n").as_bytes(),
                    0o644,
                )
                .map_err(wrote)?;
            image
                .put(
                    PROGRAM,
                    Entry::file(b"#!".to_vec(), self.mode).owned_by(Owner::ROOT),
                )
                .map_err(wrote)?;
            image.by_modules_as_before(before);
            let cached = self.packages.join("archives").join(FILE);
            match self.also {
                Also::Nothing => {}
                Also::Remove => std::fs::remove_file(&cached).expect("taken away"),
                Also::Replace => std::fs::write(&cached, b"another").expect("replaced"),
            }
            Ok(())
        }

        fn kept_packages(&self) -> Option<PathBuf> {
            Some(self.packages.clone())
        }
    }

    /// A module of one step that runs a program -- and then, if it is told
    /// to, writes the package's program over itself, set-user-ID.
    struct Installs {
        then_writes: bool,
    }

    impl Module for Installs {
        fn id(&self) -> &'static str {
            "installs"
        }
        fn cache_epoch(&self) -> u64 {
            1
        }
        fn installs_packages(&self) -> bool {
            false
        }
        fn steps(
            &self,
            _: &atomos_config::Config,
            _: &atomos_modulekit::Generated,
        ) -> Result<Vec<Step>, atomos_modulekit::Error> {
            Ok(vec![Step::new(
                "installs",
                "install demo",
                atomos_modulekit::Limit::minutes(1),
            )])
        }
        fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
            build
                .sandbox
                .run(build.image, &[], &BTreeMap::new())
                .map_err(|refusal| {
                    atomos_modulekit::Error::sandboxed("installs", "installing", refusal)
                })?;
            if self.then_writes {
                build
                    .image
                    .put(PROGRAM, Entry::file(b"#!".to_vec(), 0o4755))
                    .map_err(|error| atomos_modulekit::Error::tree("installs", "writing", error))?;
            }
            Ok(())
        }
    }

    /// How a build goes: what the program gives its file, what else it does,
    /// whether the module writes the file after it, and whether the image
    /// had `demo` before the step.
    struct Case {
        mode: u32,
        also: Also,
        then_writes: bool,
        given: bool,
    }

    const AS_PACKAGED: Case = Case {
        mode: 0o755,
        also: Also::Nothing,
        then_writes: false,
        given: false,
    };

    /// A build of the one step, with `demo`'s `.deb` in the cache and a
    /// verified index that names it.
    fn built(name: &str, case: &Case) -> Result<Report, Error> {
        let packages =
            std::env::temp_dir().join(format!("atomos-held-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&packages);
        std::fs::create_dir_all(packages.join("archives")).expect("a cache");
        let deb = deb();
        std::fs::write(packages.join("archives").join(FILE), &deb).expect("cached");
        let catalogue = Catalogue::of(
            &format!(
                "demo\t1:1.0\tall\t{}\tpool/main/d/demo/demo_1.0_all.deb\t{}\t0\t\n",
                sha256(&deb),
                deb.len()
            ),
            "http://archive/debian",
        )
        .expect("a kept table");
        let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Err("offline".to_owned()) };
        let supplies = Supplies {
            catalogue: &catalogue,
            fetch: &fetch,
            images: None,
            builds: None,
        };
        let mut registry = Registry::new();
        registry
            .add(Box::new(Installs {
                then_writes: case.then_writes,
            }))
            .expect("registers");
        let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
        let plan = crate::plan::derive(&config, &registry, &crate::plan::Auxiliary::new())
            .expect("a plan");
        let mut image = Rootfs::new();
        if case.given {
            image
                .write("/var/lib/dpkg/status", STATUS, 0o644)
                .expect("the base image's record");
        }
        let built = super::watched(
            &plan,
            &registry,
            &mut image,
            &Sources::new("/nonexistent"),
            (
                &Installing {
                    mode: case.mode,
                    also: case.also,
                    packages: packages.clone(),
                },
                Some(&supplies),
            ),
            &crate::store::Cache::none(),
            &crate::progress::Silent,
        );
        let _ = std::fs::remove_dir_all(&packages);
        built
    }

    /// The build's error, as it reads.
    fn refused(name: &str, case: &Case) -> (Error, String) {
        let Err(error) = built(name, case) else {
            panic!("{name}: let through");
        };
        let said = error.to_string();
        (error, said)
    }

    #[test]
    fn a_file_installed_as_its_package_says_lets_the_step_stand() {
        built("as-packaged", &AS_PACKAGED).unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn a_file_unlike_its_package_stops_the_build_and_is_named() {
        let (error, said) = refused(
            "unlike",
            &Case {
                mode: 0o4755,
                ..AS_PACKAGED
            },
        );
        assert!(matches!(error, Error::UnlikeTheirPackages { .. }), "{said}");
        assert!(
            said.contains("demo /usr/bin/demo: mode 0755, the image has 4755"),
            "{said}"
        );
    }

    #[test]
    fn a_deb_the_programs_took_away_or_replaced_stops_the_build() {
        for (name, also, why) in [
            ("removed", Also::Remove, "is not in the package cache"),
            (
                "replaced",
                Also::Replace,
                "not the file the index this build verified names",
            ),
        ] {
            let (error, said) = refused(
                name,
                &Case {
                    mode: 0o4755,
                    also,
                    ..AS_PACKAGED
                },
            );
            assert!(matches!(error, Error::PackageUnread { .. }), "{said}");
            assert!(said.contains(why), "{name}: {said}");
        }
    }

    #[test]
    fn a_package_the_step_was_given_and_whose_deb_is_not_there_is_passed_over() {
        built(
            "given",
            &Case {
                mode: 0o4755,
                also: Also::Remove,
                given: true,
                ..AS_PACKAGED
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn what_the_module_wrote_itself_is_no_package_s_and_is_not_asked() {
        built(
            "by-the-module",
            &Case {
                then_writes: true,
                ..AS_PACKAGED
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
    }
}
