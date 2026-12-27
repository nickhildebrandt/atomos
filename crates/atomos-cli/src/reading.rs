// SPDX-License-Identifier: Apache-2.0

//! Reading a configuration, the way every command that takes one reads it.
//!
//! `validate` and `build` both do this and neither may do it differently: a
//! build that checked less than `validate` would be a build that succeeds on a
//! configuration the check refuses (master prompt section 24). So the reading
//! is four steps on the command's route, in one order, here.
//!
//! **Resolution comes first** (§14b): each file is read as YAML and its
//! `variables` taken from it before anything else, every variable is resolved
//! once -- a literal, a file, a command on the build machine -- and the file
//! is read with each `${name}` the value of its variable, the project's ones
//! known in every machine's file (decision 0282). What is checked, planned and
//! built is that, so there is nothing left to look up anywhere behind it.
//!
//! **Once for the command** (decision 0016): a command reads its project
//! into one [`Resolution`], and every machine it is about carries that one
//! ([`Place::Machine`]). The project's file is read and its variables
//! resolved when the command finds it; every machine's file, the first time
//! any machine is asked for, and every machine assembled with the others
//! then too -- each once, however many machines the command reads. So a
//! variable whose command says something else each time it runs has one
//! value in every machine of the run, and a project of many machines is
//! read once, not once for each of them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context as _, Error};
use atomos_config::inputs;
use atomos_config::warnings::{Said, Warning};
use atomos_output::{Output, Route, Summary};

/// The four steps of reading a configuration, put on a route before they run.
pub(crate) struct Reading {
    read: usize,
    check: usize,
    inputs: usize,
    secrets: usize,
}

impl Reading {
    /// The steps, at the end of the route as it is.
    pub(crate) fn on(route: &Route) -> Self {
        Self {
            read: route.add("Read configuration and resolve variables"),
            check: route.add("Check schema and coherence"),
            inputs: route.add("Check build inputs on this machine"),
            secrets: route.add("Check secret references against the vault"),
        }
    }
}

/// A configuration as a command has it: the model, and what filling it in took.
///
/// The second half is not decoration. A value that came from a command is an
/// input like a package version (§13), so where it came from is said, and a
/// person who asks why a machine says `v2.1.3` gets the command that said so
/// -- and the record the value, as no line says one.
pub(crate) struct Read {
    /// The configuration itself, its variables put in and checked.
    pub(crate) config: atomos_config::schema::Config,
    /// Every variable it was read with -- its project's, then its own -- and
    /// where each value came from.
    pub(crate) variables: Vec<atomos_engine::variables::Filled>,
    /// What there is to say about the secrets it names.
    pub(crate) secrets: Secrets,
    /// The entries of a project's vault no machine of it refers to.
    pub(crate) unused: Vec<String>,
    /// What is said of the machine's SSH host certificate where it ends
    /// soon, once it is bound (`crate::ssh_hosts::bound`).
    pub(crate) lagging: Vec<atomos_config::warnings::Warning>,
    /// Every variable the reading filled, of every file it read -- the
    /// machine's, the project's and its other machines' -- each with the
    /// file that declares it, as the record of a build writes them
    /// ([`atomos_engine::variables::written`]).
    pub(crate) recorded: Vec<atomos_engine::manifest::Variable>,
}

/// What the secrets a configuration names come to.
pub(crate) enum Secrets {
    /// It names none.
    None,
    /// It names some, and every one is in the vault beside it -- but those
    /// the project derives and the vault lacks yet, which the build makes.
    Held { names: usize, unmade: Vec<String> },
    /// It names some, and there is no vault beside it to check them against:
    /// the step that makes one ([`crate::vault::made_by`]).
    NoVault {
        names: usize,
        vault: PathBuf,
        made_by: String,
    },
}

/// What a command reads: one machine of a project (round 15) -- assembled
/// from the project's file and its own -- or a file that is no machine's.
#[derive(Debug, Clone)]
pub(crate) enum Place {
    /// A file of its own: an image built already, which `atomos test` boots
    /// as it is -- or, inside atomos, the configuration it builds the prober
    /// from. A person's configuration is always a machine of a project
    /// (Q-271), and one named alone is refused ([`places`]).
    File(PathBuf),
    /// A machine of `project`.
    Machine {
        /// The project, as the command read it: the one every machine of
        /// the command carries.
        project: Arc<Resolution>,
        /// The machine's name, its entry's.
        name: String,
        /// The machine's own file.
        file: PathBuf,
    },
}

impl Place {
    /// The machine's name in its project; none for a file of its own.
    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::File(_) => None,
            Self::Machine { name, .. } => Some(name),
        }
    }

    /// What is kept beside: the configuration's file, or the project's --
    /// its vault, its keys.
    pub(crate) fn home(&self) -> &Path {
        match self {
            Self::File(file) => file,
            Self::Machine { project, .. } => project.file(),
        }
    }

    /// The file the machine is described in, whose directory its inputs are
    /// read from.
    pub(crate) fn file(&self) -> &Path {
        match self {
            Self::File(file) | Self::Machine { file, .. } => file,
        }
    }

    /// Its project's file, where it is a machine of one: what the tests the
    /// project writes of it name their files' sources relative to.
    pub(crate) fn project(&self) -> Option<&Path> {
        match self {
            Self::File(_) => None,
            Self::Machine { project, .. } => Some(project.file()),
        }
    }

    /// Where the material a build makes is kept: beside the configuration,
    /// or beside the project in a directory of the machine's own -- two
    /// machines of one project are two identities.
    pub(crate) fn keys(&self) -> PathBuf {
        match self {
            Self::File(file) => crate::material::beside(file),
            Self::Machine { project, name, .. } => {
                crate::material::beside(project.file()).join(name)
            }
        }
    }

    /// Where the instance's root is for a command given `keys`: there where
    /// it holds one, or else where [`Place::shared_keys`] keeps it.
    pub(crate) fn root_in(&self, keys: Option<&PathBuf>) -> PathBuf {
        keys.filter(|keys| keys.join(crate::derived::CA_ROOT_FILE).is_file())
            .cloned()
            .unwrap_or_else(|| self.shared_keys())
    }

    /// Where what is the whole instance's rather than one machine's is kept
    /// -- the internal CA's root, which every machine's devices trust: beside
    /// the configuration, or beside the project, above its machines' own.
    pub(crate) fn shared_keys(&self) -> PathBuf {
        match self {
            Self::File(file) => crate::material::beside(file),
            Self::Machine { project, .. } => crate::material::beside(project.file()),
        }
    }

    /// What binds its configuration: [`Place::shared_keys`] and
    /// [`Place::keys`].
    pub(crate) fn bound_by(&self) -> Keys {
        Keys {
            shared: self.shared_keys(),
            machine: self.keys(),
        }
    }
}

/// Where the material that binds a machine's configuration is read from --
/// the public halves a build made and wrote beside the project: the
/// instance's root, its SSH host authority, the machine's certificate.
/// They are the instance's, not a commit's, and a checkout has none.
pub(crate) struct Keys {
    /// The project's, every machine's.
    pub(crate) shared: PathBuf,
    /// The machine's own.
    pub(crate) machine: PathBuf,
}

impl Keys {
    /// Those of the machine `name` of the project whose file is `project`,
    /// as [`Place::bound_by`] says them of its place.
    pub(crate) fn of_machine(project: &Path, name: &str) -> Self {
        let shared = crate::material::beside(project);
        Self {
            machine: shared.join(name),
            shared,
        }
    }
}

/// Which of a project's machines a command was given.
enum Only {
    /// The project: every machine of it.
    Every,
    /// One, by its name.
    Called(String),
    /// One, by its file beside the project's.
    DescribedIn(String),
}

/// What a command was given, or found: a project -- its file, or its
/// directory -- or a machine of a project, by its file or, in the project's
/// directory, by its name; or an image, which only a test boots. Nothing
/// given: the project in the working directory, every machine of it.
///
/// # Errors
///
/// As [`located`].
pub(crate) fn places(named: Option<&Path>) -> Result<Vec<Place>, Error> {
    located(named).map(|located| located.places)
}

/// What [`located`] found.
pub(crate) struct Located {
    /// What is kept beside -- the vault, the keys: the project's file, or
    /// the file named alone ([`Place::home`]).
    pub(crate) home: PathBuf,
    /// The machines the command is about.
    pub(crate) places: Vec<Place>,
    /// What is to be said of the project's administrators' keys and of its
    /// recovery key, at the command's end ([`remind`]).
    pub(crate) reminders: Vec<Warning>,
    /// The project's acknowledgements, where the places are every machine of
    /// it, and none where they are a part: what none of the machines raises
    /// can be said of all of them alone.
    pub(crate) acknowledged: Acknowledged,
    /// The project, where the places are every machine of it: what its
    /// workloads and their entries derive is said of the project, not of a
    /// machine, once its machines' files are read ([`platform`]).
    pub(crate) project: Option<Arc<Resolution>>,
}

/// The project's acknowledgements, and the file they are written in.
#[derive(Default)]
pub(crate) struct Acknowledged {
    /// The project's file, as the command names it.
    pub(crate) file: String,
    /// Its `acknowledge`.
    pub(crate) acknowledge: Vec<atomos_config::schema::acknowledge::Acknowledgement>,
}

impl Located {
    /// Every machine of `project`: with its acknowledgements and the
    /// project.
    fn every(places: Vec<Place>, reminders: Vec<Warning>, project: Arc<Resolution>) -> Self {
        Self {
            home: project.file.clone(),
            places,
            reminders,
            acknowledged: Acknowledged {
                file: project.display.clone(),
                acknowledge: project.project.acknowledge.clone(),
            },
            project: Some(project),
        }
    }

    /// A file that is no project's machine: an image, or atomos's own.
    fn alone(place: Place) -> Self {
        Self {
            home: place.home().to_owned(),
            places: vec![place],
            reminders: Vec::new(),
            acknowledged: Acknowledged::default(),
            project: None,
        }
    }
}

/// [`places`], and what is to be said of the project's administrators' keys
/// (Q-389): each that expires within a month, or expired and renews itself
/// still -- the key of the person at the keyboard in a warning of its own --
/// for the command to say with its other warnings, at its end ([`remind`]).
///
/// # Errors
///
/// Nothing that names a project or one of its machines; a configuration
/// with no project beside it, which no machine is (Q-271); a project that
/// does not read, or that lists an administrator's key past the days it
/// renews itself on.
pub(crate) fn located(named: Option<&Path>) -> Result<Located, Error> {
    match what_was_given(named)? {
        Given::Alone(place) => Ok(Located::alone(place)),
        Given::Project(project, only) => of_the_project(&project, only, reminded),
    }
}

/// [`located`] of a project that is compared and never built -- the
/// baseline `atomos diff` holds a project to -- with nothing to say of its
/// administrators' keys: their days are the project's as it is now, and a
/// key since renewed or retired is no reason to refuse its past.
///
/// # Errors
///
/// As [`located`], but for its administrators' keys.
pub(crate) fn located_without_reminders(named: &Path) -> Result<Located, Error> {
    match what_was_given(Some(named))? {
        Given::Alone(place) => Ok(Located::alone(place)),
        Given::Project(project, only) => of_the_project(&project, only, |_, _| Ok(Vec::new())),
    }
}

/// [`located`], for a build from a record whose variables are `variables`
/// (Q-328): every file of the project resolved from here on -- its own
/// first -- takes its variables as the record names them, whoever reads it
/// ([`resolved`]).
///
/// # Errors
///
/// As [`located`]; an image, which is built already and no machine of a
/// project, as a record is one machine's; and a second build from a record
/// in one invocation, which `--from-record` never asks.
pub(crate) fn located_from(
    named: Option<&Path>,
    variables: Vec<atomos_engine::manifest::Variable>,
) -> Result<Located, Error> {
    let (project, only) = match what_was_given(named)? {
        Given::Project(project, only) => (project, only),
        Given::Alone(image) => anyhow::bail!(
            "{} is an image, built already: a record is one machine's of a project, and a build \
             from it builds that machine again (Q-328)",
            image.file().display()
        ),
    };
    let taken = Taken {
        project: project.clone(),
        variables,
    };
    anyhow::ensure!(TAKEN.set(taken).is_ok(), ONE_RECORD);
    of_the_project(&project, only, reminded)
}

/// Said where one invocation would take a second record: `--from-record`
/// names one, and a build from it is one machine's.
const ONE_RECORD: &str =
    "a build from a record takes one record, and this invocation has taken one already";

/// What a command was given, before any file of it is read: a file that is
/// no project's machine, or a project and which of its machines.
enum Given {
    /// An image, built already.
    Alone(Place),
    /// The project whose file it is, and which of its machines.
    Project(PathBuf, Only),
}

/// What `named` is ([`located`]), its files not read yet.
fn what_was_given(named: Option<&Path>) -> Result<Given, Error> {
    let project_in = |directory: &Path| {
        let file = directory.join(atomos_config::project::FILE);
        file.is_file().then_some(file)
    };
    let (project, only) = match named {
        Some(named) if named.is_dir() => match project_in(named) {
            Some(project) => (project, Only::Every),
            None => anyhow::bail!(
                "{} holds no {}: a project is a directory with one; `atomos init` makes one",
                named.display(),
                atomos_config::project::FILE
            ),
        },
        Some(named) if named.file_name() == Some(atomos_config::project::FILE.as_ref()) => {
            (named.to_owned(), Only::Every)
        }
        // An image built already is booted as it is, whatever is beside it.
        Some(named) if named.is_file() && !configuration(named)? => {
            return Ok(Given::Alone(Place::File(named.to_owned())));
        }
        // A machine's file is read as the project beside it reads it: alone,
        // it has neither a name nor the networks it is on.
        Some(named) if named.exists() || named.components().count() > 1 => {
            match (
                project_in(crate::program::directory_of(named)),
                named.file_name().and_then(|file| file.to_str()),
            ) {
                (Some(project), Some(file)) => (project, Only::DescribedIn(file.to_owned())),
                _ => return alone(named).map(Given::Alone),
            }
        }
        Some(machine) => match (project_in(Path::new(".")), machine.to_str()) {
            (Some(project), Some(name)) => (project, Only::Called(name.to_owned())),
            _ => anyhow::bail!(
                "{} is neither a file nor a machine of a project here: the working directory \
                 holds no {}; `atomos init` makes one",
                machine.display(),
                atomos_config::project::FILE
            ),
        },
        None => match project_in(Path::new(".")) {
            Some(project) => (project, Only::Every),
            None => anyhow::bail!(no_project_here()),
        },
    };
    Ok(Given::Project(project, only))
}

/// [`located`], of the project whose file is `project` and its machines
/// `only` names, what is to be said of its keys `reminded`.
fn of_the_project(
    project: &Path,
    only: Only,
    reminded: impl Fn(&str, &atomos_config::project::Project) -> Result<Vec<Warning>, Error>,
) -> Result<Located, Error> {
    let resolution = resolution(project)?;
    let (display, read) = (&resolution.display, &resolution.project);
    let reminders = reminded(display, read)?;
    let machines: Vec<Place> = read
        .machines
        .iter()
        .filter(|entry| match &only {
            Only::Every => true,
            // A pair by its name, as its members both.
            Only::Called(name) => {
                entry.name.value == *name
                    || entry
                        .pair
                        .as_ref()
                        .is_some_and(|membership| membership.pair.value == *name)
            }
            Only::DescribedIn(file) => entry.file() == *file,
        })
        .map(|entry| resolution.place(entry))
        .collect();
    let listed = |each: fn(&atomos_config::project::Entry) -> String| {
        read.machines
            .iter()
            .map(each)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match only {
        // Said as both, since it is either: `first-image.img` before the
        // build that makes it was read as a machine, and only said so
        // (stage 3, 2026-12-17).
        Only::Called(name) if machines.is_empty() => anyhow::bail!(
            "{name:?} is no file here, and {display} has no machine called so; its machines are \
             {}",
            listed(|entry| entry.name.value.to_string())
        ),
        Only::DescribedIn(file) if machines.is_empty() => anyhow::bail!(
            "{file} is beside {display} and describes none of its machines; their files \
             are {}",
            listed(atomos_config::project::Entry::file)
        ),
        Only::Every => Ok(Located::every(machines, reminders, Arc::clone(&resolution))),
        Only::Called(_) | Only::DescribedIn(_) => Ok(Located {
            home: project.to_owned(),
            places: machines,
            reminders,
            acknowledged: Acknowledged::default(),
            project: None,
        }),
    }
}

/// What is said of the project shown as `display`, read as `read`, by every
/// command that reads its machines: an administrator's key near or past its
/// day (Q-389) -- one past renewing itself refused before any is built --
/// and every use of the recovery key no administrator confirmed yet
/// (Q-384).
fn reminded(display: &str, read: &atomos_config::project::Project) -> Result<Vec<Warning>, Error> {
    let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
    let mut reminders = atomos_config::schema::administrators::reminders(
        display,
        &read.administrators,
        today,
        own_public_key().as_ref(),
    )?;
    reminders.extend(atomos_config::schema::recovery::notices(
        display,
        (read.recovery.as_ref(), &read.administrators),
        today,
    )?);
    reminders.extend(recovery_warnings());
    Ok(reminders)
}

/// The public half of the administrator key of the person at the keyboard,
/// beside the key as `<key>.pub`, where it is there and reads: whose
/// reminders are said to them. Read without its passphrase, and nobody's
/// where it is not there.
pub(crate) fn own_public_key() -> Option<atomos_vault::administrator::PublicKey> {
    let file = crate::admin::public_file(&crate::vault::key_file().ok()?);
    let written = std::fs::read_to_string(file).ok()?;
    atomos_vault::administrator::PublicKey::read(written.trim()).ok()
}

/// What [`located`] found to say of the project's administrators' keys, said
/// as the command's other warnings are: at its end.
pub(crate) fn remind(output: &Output, reminders: &[Warning]) {
    for reminder in reminders {
        warn(output, reminder);
    }
}

/// Whether the file `named` is a configuration -- text -- rather than an
/// image, by what it begins with.
fn configuration(named: &Path) -> Result<bool, Error> {
    let mut start = Vec::with_capacity(crate::testing::LOOKED_AT);
    std::fs::File::open(named)
        .and_then(|file| {
            std::io::Read::read_to_end(
                &mut std::io::Read::take(file, crate::testing::LOOKED_AT as u64),
                &mut start,
            )
        })
        .with_context(|| format!("cannot read {}", named.display()))?;
    Ok(crate::testing::a_configuration(&start))
}

/// A file named with no project beside it: an image, which a test boots as
/// it is -- or a configuration, which is refused, as every machine is one of
/// a project (Q-271).
fn alone(named: &Path) -> Result<Place, Error> {
    if configuration(named)? {
        anyhow::bail!(
            "{} has no {} beside it, and a configuration is always a machine of a project \
             (Q-271): `atomos init` there makes the project, and the file its machine's -- \
             its `name` the machine's entry",
            named.display(),
            atomos_config::project::FILE
        );
    }
    Ok(Place::File(named.to_owned()))
}

/// Said where a command was given nothing and the working directory is no
/// project's.
fn no_project_here() -> String {
    format!(
        "nothing is named, and the working directory holds no {}: name a project or one of \
         its machines, or `atomos init` makes one here",
        atomos_config::project::FILE
    )
}

/// The project whose file is at `project`, as the cache names it: every
/// link followed, or where it would be where it is not there.
pub(crate) fn project_named(project: &Path) -> PathBuf {
    std::fs::canonicalize(project)
        .or_else(|_| std::path::absolute(project))
        .unwrap_or_else(|_| project.to_owned())
}

/// The project the machine at `place` is of, as the roots of the cache
/// name it -- the path its file is at, every link followed, so that one
/// project is one wherever it is built from, and the name the file gives it,
/// which outlives the checkout -- with how much of the build machine's cache
/// what its own builds alone use may take, where its file says
/// (`cache.size`). None for a file that is no project's machine.
pub(crate) fn project_cache(place: &Place) -> Option<(atomos_cache::roots::Project, Option<u64>)> {
    let Place::Machine { project, .. } = place else {
        return None;
    };
    let size = project
        .project
        .cache
        .as_ref()
        .and_then(atomos_config::schema::cache::Cache::size_bytes);
    Some((
        atomos_cache::roots::Project {
            file: project_named(&project.file),
            name: project.project.name.value.clone(),
        },
        size,
    ))
}

/// A project's file read with its variables resolved and put in (§14b,
/// decision 0282): the project, and its variables as they were filled.
///
/// # Errors
///
/// The file does not read, a variable cannot be filled, or a `${name}` in it
/// is refused.
pub(crate) fn project_read(
    path: &Path,
    display: &str,
    source: &str,
) -> Result<
    (
        atomos_config::project::Project,
        atomos_engine::variables::Resolved,
    ),
    Error,
> {
    as_read(display, source);
    let resolved = resolved(
        path,
        display,
        source,
        Some((path, atomos_config::project::FILE)),
    )?;
    let scope = atomos_config::substitution::Scope {
        own: Some(&resolved.values),
        project: None,
    };
    let read = atomos_config::project::read_with(display, source, &scope)?;
    Ok((read, resolved))
}

/// A project as one command reads it (§14b, decision 0016): its file read
/// and its variables resolved when the command finds it ([`resolution`]),
/// and -- the first time any machine of it is asked for -- every machine's
/// file read and its variables resolved, and every machine assembled with
/// the others; what the machines need of each other judged once where it
/// is met. Each once for the command: every machine of it the command is
/// about carries this one ([`Place::Machine`]).
///
/// What failed is not kept: a machine's file that did not read is read
/// again by the next who asks, so that each who asks is told why with the
/// error as it is.
pub(crate) struct Resolution {
    /// The project's file.
    file: PathBuf,
    /// The project's file, as the commands name it.
    display: String,
    /// The project's file as it was read: what the project's vault is held
    /// to is the file the command read, and no other
    /// ([`Resolution::source`]).
    source: String,
    /// The project.
    project: atomos_config::project::Project,
    /// The project's variables, filled.
    variables: atomos_engine::variables::Resolved,
    /// Every machine's file, read and its variables resolved.
    written: OnceLock<Written>,
    /// Every machine, assembled.
    assembled: OnceLock<Assembled>,
    /// That what the machines need of each other is met (Q-464): judged
    /// once, where it is met.
    met: OnceLock<()>,
}

impl std::fmt::Debug for Resolution {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Resolution")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

/// The files of a project's machines, each read once and its variables
/// resolved once: the two members of a router pair are described in one.
struct Written {
    /// Each file once, in the order the project's entries first name it.
    files: Vec<MachineFile>,
    /// For each of the project's entries, in their order, its file: an
    /// index into `files`.
    of_entry: Vec<usize>,
}

/// A machine's file, read, its variables resolved.
struct MachineFile {
    /// The file, as the project names it: its path from the project's
    /// directory, its entry's `file`.
    file: String,
    /// The file, as the commands name it.
    display: String,
    /// What it holds.
    source: String,
    /// Its own variables, filled.
    variables: atomos_engine::variables::Resolved,
}

/// Every machine of a project, assembled.
struct Assembled {
    /// Each machine, in the order of the project's entries.
    machines: Vec<Machine>,
    /// Every entry of the project's vault any of them refers to.
    referred: BTreeSet<String>,
}

/// What a command's reading step gathers of the place it reads.
enum Gathered<'p> {
    /// A file of its own, as it is written, its own variables resolved.
    Alone(String, atomos_engine::variables::Resolved),
    /// A machine of a project: the project, and the machine's name.
    Machine(&'p Resolution, &'p str),
}

/// One machine of a project as a command has it once assembled.
pub(crate) struct Machine {
    /// Its name, its entry's.
    pub(crate) name: String,
    /// Its configuration.
    pub(crate) config: atomos_config::schema::Config,
    /// The variables it was read with -- its project's, then its own -- as
    /// they were filled.
    pub(crate) variables: Vec<atomos_engine::variables::Filled>,
}

/// The project whose file is `project`, read and its variables resolved:
/// the one reading a command makes of it ([`Resolution`]).
///
/// # Errors
///
/// The file does not read, a variable cannot be filled, or a `${name}` in
/// it is refused.
pub(crate) fn resolution(project: &Path) -> Result<Arc<Resolution>, Error> {
    let display = project.display().to_string();
    let source = hand_written(project)?;
    let (read, variables) = project_read(project, &display, &source)?;
    Ok(Arc::new(Resolution {
        file: project.to_owned(),
        display,
        source,
        project: read,
        variables,
        written: OnceLock::new(),
        assembled: OnceLock::new(),
        met: OnceLock::new(),
    }))
}

/// The machine `name` of the project whose file is `project`, read as a
/// command reads it: anew, so that what it is told is what the files say
/// now.
#[cfg(test)]
pub(crate) fn machine_of(project: &Path, name: &str) -> Place {
    resolution(project)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
        .places()
        .into_iter()
        .find(|place| matches!(place, Place::Machine { name: called, .. } if called == name))
        .unwrap_or_else(|| panic!("{} has no machine {name}", project.display()))
}

/// The machine `name`, described in `file`, of a project whose file is
/// `project` and which says nothing else -- read from no disk: what a test
/// of where a machine's files and keys are kept needs, and nothing more.
#[cfg(test)]
pub(crate) fn machine_at(project: &Path, name: &str, file: &Path) -> Place {
    let display = project.display().to_string();
    let read = atomos_config::project::read_with(
        &display,
        &format!("name: test\nmachines:\n  - name: {name}\n    instances: one\n"),
        &atomos_config::substitution::Scope {
            own: None,
            project: None,
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Place::Machine {
        project: Arc::new(Resolution {
            file: project.to_owned(),
            display,
            source: String::new(),
            project: read,
            variables: atomos_engine::variables::Resolved::default(),
            written: OnceLock::new(),
            assembled: OnceLock::new(),
            met: OnceLock::new(),
        }),
        name: name.to_owned(),
        file: file.to_owned(),
    }
}

/// What `cell` holds, filled by `fill` where it holds nothing yet: filled
/// once, and kept only where it was filled.
fn once<T>(cell: &OnceLock<T>, fill: impl FnOnce() -> Result<T, Error>) -> Result<&T, Error> {
    if let Some(filled) = cell.get() {
        return Ok(filled);
    }
    let filled = fill()?;
    Ok(cell.get_or_init(|| filled))
}

impl Resolution {
    /// The project's file.
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// The project's file, as the commands name it.
    pub(crate) fn display(&self) -> &str {
        &self.display
    }

    /// The project's file, read with its variables filled.
    pub(crate) fn project(&self) -> &atomos_config::project::Project {
        &self.project
    }

    /// The project's file as the command read it.
    pub(crate) fn source(&self) -> &str {
        &self.source
    }

    /// The machine of `entry`, the project's.
    fn place(self: &Arc<Self>, entry: &atomos_config::project::Entry) -> Place {
        Place::Machine {
            project: Arc::clone(self),
            name: entry.name.value.to_string(),
            file: crate::program::directory_of(&self.file).join(entry.file()),
        }
    }

    /// Every machine of the project, in its order.
    pub(crate) fn places(self: &Arc<Self>) -> Vec<Place> {
        self.project
            .machines
            .iter()
            .map(|entry| self.place(entry))
            .collect()
    }

    /// Every machine's file, read and its own variables resolved -- once,
    /// however many machines it describes: a pair's members are of one
    /// file, and its commands answer once for both.
    ///
    /// # Errors
    ///
    /// A machine's file is not there or does not read, or a variable of it
    /// cannot be filled.
    fn written(&self) -> Result<&Written, Error> {
        once(&self.written, || {
            let directory = crate::program::directory_of(&self.file);
            let mut files: Vec<MachineFile> = Vec::with_capacity(self.project.machines.len());
            let mut of_entry = Vec::with_capacity(self.project.machines.len());
            for entry in &self.project.machines {
                let named = entry.file();
                if let Some(index) = files.iter().position(|written| written.file == named) {
                    of_entry.push(index);
                    continue;
                }
                let file = directory.join(&named);
                let display = file.display().to_string();
                let source = hand_written_or(&file, |error| {
                    unread(&self.display, entry, &display, &error).into()
                })?;
                // A file's variables are read and run beside that file, as a
                // lone file's are: a machine's file may lie below the
                // project's.
                let variables = resolved(&file, &display, &source, Some((&self.file, &named)))?;
                of_entry.push(files.len());
                files.push(MachineFile {
                    file: named,
                    display,
                    source,
                    variables,
                });
            }
            Ok(Written { files, of_entry })
        })
    }

    /// Every machine, assembled -- once: each machine's file read with its
    /// own variables and its project's put in, and every one put together
    /// with what of the project it is on -- every one, though one is asked
    /// for: what a machine is told of the others is part of it.
    ///
    /// # Errors
    ///
    /// As [`Resolution::written`]; a machine's file is refused, or the
    /// project's machines together are.
    fn assembled(&self) -> Result<&Assembled, Error> {
        once(&self.assembled, || {
            let written = self.written()?;
            let read = self.image_files()?;
            let used: Vec<_> = read
                .iter()
                .map(|(_, _, machine)| machine.used.clone())
                .collect();
            let assembled =
                atomos_config::project::assemble_every(&self.project, &self.display, read)?;
            // A machine's inputs are the project's variables its
            // configuration holds -- those the project's file uses, and
            // those its own file does -- and its own: one only another
            // machine uses is none of its.
            let machines: Vec<Machine> = assembled
                .into_iter()
                .zip(&written.of_entry)
                .zip(used)
                .map(|(((entry, _, config), &file), used)| Machine {
                    name: entry.name.value.to_string(),
                    config,
                    variables: self
                        .variables
                        .how
                        .iter()
                        .filter(|filled| {
                            self.project.used.contains(&filled.name) || used.contains(&filled.name)
                        })
                        .chain(&written.files[file].variables.how)
                        .cloned()
                        .collect(),
                })
                .collect();
            let referred = machines
                .iter()
                .flat_map(|machine| machine.config.references())
                .map(|reference| reference.entry.into_owned())
                .collect();
            Ok(Assembled { machines, referred })
        })
    }

    /// Every machine of the project, assembled ([`Resolution::assembled`]),
    /// in its order.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`].
    pub(crate) fn machines(&self) -> Result<&[Machine], Error> {
        Ok(&self.assembled()?.machines)
    }

    /// Every entry of the project's vault any machine of it refers to.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`].
    pub(crate) fn referred(&self) -> Result<&BTreeSet<String>, Error> {
        Ok(&self.assembled()?.referred)
    }

    /// The machine called `name`, assembled as every one is.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`], and the project has no machine called
    /// so, or it is a member of a router pair whose addresses nothing holds
    /// yet.
    pub(crate) fn machine(&self, name: &str) -> Result<&Machine, Error> {
        let machine = self
            .machines()?
            .iter()
            .find(|machine| machine.name == name)
            .with_context(|| format!("{} has no machine called {name:?}", self.display))?;
        // A member of a router pair waits for what holds the pair's addresses.
        atomos_config::project::awaiting_vrrp(&self.display, &machine.config)?;
        Ok(machine)
    }

    /// Whether what the project's machines need of each other is met
    /// (Q-464), as `judge` says of every machine assembled: judged the first
    /// time it is asked, and, where it is met, met for the command -- it is
    /// a fact of every machine together, which nothing in the run changes.
    /// What is not met is judged again by whoever asks, and said to them.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`], and what `judge` refuses.
    pub(crate) fn met<Unmet>(
        &self,
        judge: impl FnOnce(&[Machine]) -> Result<Result<(), Unmet>, Error>,
    ) -> Result<Result<(), Unmet>, Error> {
        if self.met.get().is_some() {
            return Ok(Ok(()));
        }
        let judged = judge(self.machines()?)?;
        if judged.is_ok() {
            self.met.get_or_init(|| ());
        }
        Ok(judged)
    }

    /// Every variable of every file of the project -- its own and every
    /// machine's, whichever machine is built: each is filled to assemble
    /// any one -- once, as the record of a build writes them, each with the
    /// file that declares it as the project names it ([`Taken::of`]).
    ///
    /// # Errors
    ///
    /// As [`Resolution::written`].
    fn recorded(&self) -> Result<Vec<atomos_engine::manifest::Variable>, Error> {
        let project =
            self.variables.how.iter().map(|filled| {
                atomos_engine::variables::written(atomos_config::project::FILE, filled)
            });
        let machines = self.written()?.files.iter().flat_map(|written| {
            written
                .variables
                .how
                .iter()
                .map(|filled| atomos_engine::variables::written(&written.file, filled))
        });
        Ok(project.chain(machines).collect())
    }

    /// Every machine's file of the project, each read with its own variables
    /// and its project's put in: each machine's entry, its file as it is
    /// said, and the file read.
    ///
    /// # Errors
    ///
    /// As [`Resolution::written`], and an image file is refused.
    fn image_files(
        &self,
    ) -> Result<
        Vec<(
            &atomos_config::project::Entry,
            String,
            atomos_config::project::ImageFile,
        )>,
        Error,
    > {
        let written = self.written()?;
        let mut read = Vec::with_capacity(self.project.machines.len());
        let mut refused = Vec::new();
        for (entry, &file) in self.project.machines.iter().zip(&written.of_entry) {
            let file = &written.files[file];
            let scope = atomos_config::substitution::Scope {
                own: Some(&file.variables.values),
                project: Some(atomos_config::substitution::Inherited {
                    file: &self.display,
                    declared: &self.project.variables,
                    values: &self.variables.values,
                }),
            };
            // Every file's refusals, each file read whatever another's says:
            // what a person mends in one pass (D-20261225-0413-6).
            match atomos_config::project::image_with(&file.display, &file.source, &scope) {
                Ok(machine) => read.push((entry, file.display.clone(), machine)),
                Err(error) => refused.push(error),
            }
        }
        if let Some(refused) = atomos_config::error::Error::every(refused) {
            return Err(refused.into());
        }
        Ok(read)
    }
}

/// A machine's file, `display`, that `entry` of the project's file `project`
/// names and that did not read, `error`: refused at the entry's line, which
/// is where it is named -- by its `file`, or by its name where its file is
/// the name's.
fn unread(
    project: &str,
    entry: &atomos_config::project::Entry,
    display: &str,
    error: &std::io::Error,
) -> atomos_config::error::Error {
    // A `file` written where the entry is, or else its name -- which a
    // member of a router pair is given at its pair's name.
    let written = entry
        .file
        .as_ref()
        .filter(|file| file.defined != entry.name.defined);
    let (location, field) = written.map_or_else(
        || (atomos_config::schema::at(&entry.name), "machines.name"),
        |file| (atomos_config::schema::at(file), "machines.file"),
    );
    let machine = match entry.pair {
        Some(_) => "router pair",
        None => "machine",
    };
    let (found, remedy) = match error.kind() {
        std::io::ErrorKind::NotFound => (
            format!("nothing at {display}"),
            "write the machine's file there -- a machine joins its project with a line here \
             and a file of its own -- or name the file it is described in with the entry's \
             `file`",
        ),
        std::io::ErrorKind::PermissionDenied => (
            format!("{display}, which this user may not read"),
            "give the user who runs atomos the right to read it, or name a file they may read \
             with the entry's `file`",
        ),
        _ => (
            format!(
                "{display}, which did not read: {}",
                atomos_error::said(error)
            ),
            "make the file readable where it is, or name another with the entry's `file`",
        ),
    };
    atomos_config::error::Invalid {
        path: project.to_owned(),
        location,
        field: field.to_owned(),
        problem: format!(
            "the {machine} {:?} is described in no file that reads",
            entry.known_as()
        ),
        expected: format!("{display}, a file this user can read"),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// What the project's workloads and their entries derive, and what their
/// lines raise (roadmap M5.87), and every workload's observation plan
/// (roadmap M5.167), its machines' files read: which of them
/// provides a network, and so holds no workload's data, is the file's to
/// say.
///
/// # Errors
///
/// A machine's file that does not read; a workload's placement on a
/// machine that provides a network; a workload's dashboard file that does
/// not read or that its check refuses; two workloads of one name observed
/// apart.
pub(crate) fn platform(project: &Resolution) -> Result<Platform, Error> {
    let files = project.image_files()?;
    let read: Vec<(
        &atomos_config::project::Entry,
        &str,
        &atomos_config::project::ImageFile,
    )> = files
        .iter()
        .map(|(entry, path, machine)| (*entry, path.as_str(), machine))
        .collect();
    let shown = atomos_config::workload::shown::of(&project.project, &project.display, &read)?;
    // Each workload's people's dashboards of the project's own file, read
    // and checked beside it as a machine's services' are beside its file
    // (decision 0278 section 7).
    let domain = project
        .project
        .domain
        .as_ref()
        .map(|domain| domain.value.as_str());
    let base = project.file.parent().unwrap_or_else(|| Path::new("."));
    for observed in atomos_config::observation::Observed::workloads(
        &project.display,
        &project.project.workloads,
    ) {
        atomos_config::observation::dashboards::read(&observed, "workloads", base, domain)?;
    }
    let observation =
        atomos_config::observation::of_project(&project.project, &project.display, &read)?.map(
            |plans| {
                plans
                    .iter()
                    .flat_map(atomos_config::observation::said)
                    .collect()
            },
        );
    Ok(Platform { shown, observation })
}

/// What `validate` says of the project's own lines, once, after its
/// machines.
#[derive(Default)]
pub(crate) struct Platform {
    /// Its workloads and the entries that keep their data.
    pub(crate) shown: atomos_config::workload::shown::Shown,
    /// Every workload's observation plan (roadmap M5.167): none where the
    /// project names no domain.
    pub(crate) observation: Option<Vec<atomos_config::observation::Said>>,
}

/// The entries of the project's vault `vault` that no machine of the project
/// refers to -- but for the machines' own passphrases, which the build keeps
/// there. Read without a passphrase: the names are in the clear.
fn unused(vault: &Path, referred: &BTreeSet<String>) -> Result<Vec<String>, Error> {
    if !vault.exists() {
        return Ok(Vec::new());
    }
    Ok(crate::vault::names(vault)?
        .into_iter()
        .filter(|name| !referred.contains(name) && !name.starts_with("passphrase_"))
        .collect())
}

/// The machine a file `<name>.atomos.yaml` describes: its name.
fn named_by_its_file(file: &Path) -> String {
    let name = file
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    name.strip_suffix(".atomos.yaml")
        .map_or_else(|| name.clone(), str::to_owned)
}

/// Read a configuration, resolve it, and check it, as steps on `route` --
/// in a build from a record, its variables and those of every file of its
/// project as the record names them ([`located_from`]).
///
/// Answers the configuration as the commands name it, and what was read.
pub(crate) fn checked(
    place: &Place,
    route: &Route,
    reading: &Reading,
) -> Result<(String, Read), Error> {
    let path = place.file();
    let display = path.display().to_string();
    // A machine's file with no project beside it is atomos's own -- the
    // prober's -- read as the one machine of a project that declares nothing
    // else, called as its file is named: it knows its own variables alone.
    let read = route.run(reading.read, || match place {
        Place::File(_) => {
            let source = hand_written(path)?;
            let variables = resolved(path, &display, &source, None)?;
            Ok(Gathered::Alone(source, variables))
        }
        // The project's machines' files, read and resolved by the first
        // machine of the command that is read, and by none after it.
        Place::Machine { project, name, .. } => {
            project.written().map(|_| Gathered::Machine(project, name))
        }
    })?;

    // Three parts, in order: syntax and coherence, then the inputs. The last is
    // the only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let (config, referred, variables) = route.run(reading.check, || {
        let (config, referred, variables) = match &read {
            Gathered::Machine(project, name) => {
                let machine = project.machine(name)?;
                (
                    machine.config.clone(),
                    Some(project.referred()?),
                    machine.variables.clone(),
                )
            }
            Gathered::Alone(source, variables) => (
                atomos_config::project::alone_with(
                    &display,
                    &named_by_its_file(path),
                    source,
                    &atomos_config::substitution::Scope {
                        own: Some(&variables.values),
                        project: None,
                    },
                )?,
                None,
                variables.how.clone(),
            ),
        };
        Ok::<_, anyhow::Error>((sound(&display, config)?, referred, variables))
    })?;
    route.run(reading.inputs, || {
        inputs::check(&config, path, place.project())
    })?;
    let (secrets, unused) = route.run(reading.secrets, || {
        let secrets = secrets(&display, &config, place)?;
        let unused = match &referred {
            Some(referred) => unused(&crate::vault::beside(place.home()), referred)?,
            None => Vec::new(),
        };
        Ok::<_, anyhow::Error>((secrets, unused))
    })?;
    // What the record of a build of it names: every variable filled, of
    // every file read -- a file of no project's by its own name.
    let recorded = match read {
        Gathered::Machine(project, _) => project.recorded()?,
        Gathered::Alone(_, variables) => {
            let file = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            variables
                .how
                .iter()
                .map(|filled| atomos_engine::variables::written(&file, filled))
                .collect()
        }
    };
    Ok((
        display,
        Read {
            config,
            variables,
            secrets,
            unused,
            lagging: Vec::new(),
            recorded,
        },
    ))
}

/// What is asked of a configuration once it reads, whichever way it was
/// written.
fn sound(
    display: &str,
    config: atomos_config::schema::Config,
) -> Result<atomos_config::schema::Config, Error> {
    // A finding about the configuration builds only acknowledged, with a
    // reason (decision 0154).
    atomos_config::warnings::acknowledged(display, &config)?;
    // The sockets the configuration names itself are held to the settings'
    // rules here, before anything is built: whether the rest is bound is
    // the binding's to say ([`crate::machine::bound`]), with or without a file.
    crate::machine::settings_for(display, &config, None)?;
    Ok(config)
}

/// Resolve every `vault:` reference against the vault beside the
/// configuration.
///
/// The names in a vault are stored in the clear precisely so that this can be
/// done without anybody typing a passphrase (master prompt section 20).
///
/// A vault that is **not there** is a note rather than an error: a
/// configuration is often read on a machine that is not the one holding its
/// secrets, and refusing would make `validate` useless there.
///
/// A vault that **is** there and does not hold a name is an error: that is a
/// reference to something that does not exist, which is the same kind of
/// mistake as a network nobody declared.
fn secrets(
    display: &str,
    config: &atomos_config::schema::Config,
    place: &Place,
) -> Result<Secrets, Error> {
    let path = place.home();
    let references = config.references();
    if references.is_empty() {
        return Ok(Secrets::None);
    }
    // Names, not the places they are named: one secret two fields refer to is
    // one secret.
    let names = references
        .iter()
        .map(|reference| &*reference.entry)
        .collect::<std::collections::BTreeSet<_>>()
        .len();

    let vault = crate::vault::beside(path);
    if !vault.exists() {
        return Ok(Secrets::NoVault {
            names,
            vault,
            made_by: crate::vault::made_by(place),
        });
    }

    let held = crate::vault::names(&vault)?;
    // A WireGuard key is made, not typed; and so is the internal CA's root,
    // which the clock's NTS keys are issued from: the build makes what the
    // vault lacks of them (M3.5).
    let derived = crate::derived::needed(config);
    let mut unmade = std::collections::BTreeSet::new();
    for reference in &references {
        if held.iter().any(|name| *name == *reference.entry) {
            continue;
        }
        if derived.iter().any(|key| key.entry == *reference.entry) {
            unmade.insert(format!("{} (for {})", reference.entry, reference.field));
            continue;
        }
        let remedy = format!(
            "put it in with `atomos vault set {display} {}`, or refer to one that is there",
            reference.entry
        );
        // Said of the file it is written in: a value the project gave, of
        // the project's file and of the field as that file writes it.
        let (file, field) = config
            .from_the_project
            .iter()
            .find(|owned| owned.at == reference.at && reference.field.starts_with(owned.field))
            .map_or_else(
                || (display.to_owned(), reference.field.to_owned()),
                |owned| {
                    (
                        path.display().to_string(),
                        format!("{}{}", owned.written, &reference.field[owned.field.len()..]),
                    )
                },
            );
        anyhow::bail!(
            "{file}:{}: {field}: the vault holds no entry called {:?}\n  \
             expected: one of the {} entr(ies) in {}\n  \
             found:    nothing of that name\n  \
             {remedy}",
            reference.at,
            reference.entry,
            held.len(),
            vault.display(),
        );
    }
    Ok(Secrets::Held {
        names,
        unmade: unmade.into_iter().collect(),
    })
}

impl Read {
    /// What a summary says of every configuration it is about: its secrets,
    /// its variables, what the build decided, its protection matrix as
    /// `claimed` reads it, and what nothing builds yet.
    ///
    /// The decisions always, never behind a flag: a derived decision that is
    /// only visible to somebody who asked for it is a silent one for everybody
    /// else (§6a).
    pub(crate) fn told(&self, claimed: &crate::claiming::Claimed, summary: &mut Summary) {
        match &self.secrets {
            Secrets::None => {}
            Secrets::Held { names, unmade } if unmade.is_empty() => {
                summary.row(["Secrets", &format!("{names} named, all in the vault")]);
            }
            Secrets::Held { names, unmade } => {
                summary.row([
                    "Secrets",
                    &format!(
                        "{names} named; the build makes {}, which the project derives and the \
                         vault lacks yet",
                        unmade.join(", ")
                    ),
                ]);
            }
            Secrets::NoVault { names, vault, .. } => {
                summary.row([
                    "Secrets",
                    &format!("{names} named; no vault at {}", vault.display()),
                ]);
            }
        }
        // How the vault opens, said where the secrets are (Q-123) -- and by a
        // hypervisor, by name, with the memory it costs (Q-120).
        if let Some(vault) = &self.config.vault {
            summary.row(["Vault", vault.value.unlock.value.said()]);
        }
        if !self.variables.is_empty() {
            summary.section("Variables");
            // Where each came from and how, never its value, which may be
            // anything (REQ-BUILD-717).
            for filled in &self.variables {
                summary.row([filled.name.as_str(), &filled.said()]);
            }
        }
        summary.section("Decisions");
        for decision in atomos_config::decisions::derive(&self.config) {
            summary.row([
                decision.about,
                decision.decided.as_str(),
                &format!("because {}", decision.because),
            ]);
        }
        crate::protection::summed(&claimed.protection, summary);
    }

    /// Every finding the configuration raises by itself -- its caveats, and
    /// what it says that nothing builds yet -- each with its acknowledgement,
    /// the vault's entries no machine refers to, and its SSH host
    /// certificate where it ends soon. Not every one a build raises: what
    /// the image and the archive say is the build's to add.
    pub(crate) fn warnings(&self) -> Vec<Said> {
        let raised = atomos_config::warnings::of_the_configuration(&self.config)
            .into_iter()
            .chain((!self.unused.is_empty()).then(|| {
                atomos_config::warnings::Warning::new(
                    &atomos_config::warnings::VAULT_ENTRY_UNUSED,
                    format!(
                        "the project's vault holds {} that no machine of the project refers \
                         to: a secret kept for nothing is one more to lose, and the next to \
                         refer to one by that name gets whatever it is",
                        self.unused.join(", ")
                    ),
                )
            }))
            .chain(self.lagging.iter().cloned())
            .collect();
        atomos_config::warnings::said(&self.config, raised, None)
    }

    /// What a person should know about the configuration that is neither its
    /// summary nor wrong: said after the summary, as information of the
    /// catalogue.
    pub(crate) fn noted(&self, output: &Output) {
        if let Secrets::NoVault { made_by, .. } = &self.secrets {
            output.finding(
                &atomos_config::warnings::NO_VAULT_TO_CHECK_AGAINST,
                &format!(
                    "the secrets' names would be checked against a vault without a passphrase; \
                     {made_by}"
                ),
            );
        }
    }
}

/// The internal CA's root a machine of a project is to trust, bound from the
/// first of `keys` that holds it -- the directory `--keys` names, then the
/// project's keys beside it, where the build that makes it writes it. In none, the
/// image trusts nothing of the instance's, and the configuration's warnings
/// say so (`instance-root-not-made`).
///
/// # Errors
///
/// A file there that cannot be read, or is not one certificate.
pub(crate) fn trusting(
    config: &mut atomos_config::schema::Config,
    keys: &[&Path],
) -> Result<(), Error> {
    let Some(trust) = config.trust.as_mut() else {
        return Ok(());
    };
    let mut found = None;
    for keys in keys {
        let file = keys.join(crate::derived::CA_ROOT_FILE);
        match std::fs::read_to_string(&file) {
            Ok(root) => {
                found = Some((file, root));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", file.display()));
            }
        }
    }
    let Some((file, root)) = found else {
        return Ok(());
    };
    let blocks = root.matches("-----BEGIN CERTIFICATE-----").count();
    anyhow::ensure!(
        blocks == 1 && root.trim_end().ends_with("-----END CERTIFICATE-----"),
        "{} is not the one certificate the build writes of the internal CA's root: `atomos \
         key rotate ca-root` makes the root anew and writes it there",
        file.display()
    );
    trust.root = Some(root);
    Ok(())
}

/// What binding a public half that is in none of the places it is looked
/// for does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Absent {
    /// Refuses, naming the command that makes it: a build's, whose image
    /// is to trust it.
    Refused,
    /// Binds the public half of a pair made for the run and dropped with it:
    /// a build of the recipes alone, which no such key reaches and which
    /// ships nothing -- the only one that can name it
    /// ([`crate::recipes::NothingShipped`]).
    MadeForTheRun(crate::recipes::NothingShipped),
}

/// Each link's other end's public half, which the build of either end wrote
/// beside the project (Q-274), read from the first of `keys` that has it --
/// or, in none of them, as `absent` says.
///
/// # Errors
///
/// A link whose other end's public half is in none of them, naming the
/// command that makes it, or one that is no key.
pub(crate) fn linking(
    display: &str,
    config: &mut atomos_config::schema::Config,
    keys: &[&Path],
    absent: Absent,
) -> Result<(), Error> {
    for link in &mut config.links {
        let name = atomos_config::project::LinkEnd::public_file(&link.name, &link.peer.name);
        let mut found = None;
        for keys in keys {
            let file = keys.join(&name);
            match std::fs::read_to_string(&file) {
                Ok(public) => {
                    found = Some((file, public));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("reading {}", file.display()));
                }
            }
        }
        if found.is_none() && matches!(absent, Absent::MadeForTheRun(_)) {
            let made = atomos_engine::material::WireGuardPair::made()
                .context("making a link's key for the run")?;
            link.peer.key = Some(made.public().to_owned());
            continue;
        }
        let Some((file, public)) = found else {
            anyhow::bail!(
                "{display}: the link {:?} names {}'s public key, and {name} is not where the \
                 build looks for it ({}), though the project's vault holds the key: `atomos \
                 key rotate wireguard --of {}` makes both ends' keys anew and writes it there",
                link.name,
                link.peer.name,
                keys.iter()
                    .map(|keys| keys.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                link.name
            );
        };
        let public = public.trim();
        anyhow::ensure!(
            atomos_config::schema::wireguard::public_key(public),
            "{} is not the one public key the build writes: `atomos key rotate wireguard --of \
             {}` makes the link's keys anew",
            file.display(),
            link.name
        );
        link.peer.key = Some(public.to_owned());
    }
    Ok(())
}

/// The backup's public halves the machine is configured with (Q-454), read
/// from the first of `keys` holding each -- or, in none of them, as
/// `absent` says: the hub's pulling and host keys a machine it pulls admits
/// and knows, and its own signing key it verifies its snapshots by; and
/// each pulled machine's host and fetching keys its hub knows and admits.
///
/// One in none of them, naming the command that makes it, or one that is no
/// SSH key.
pub(crate) fn backing_up(
    display: &str,
    config: &mut atomos_config::schema::Config,
    keys: &[&Path],
    absent: Absent,
) -> Result<(), Error> {
    use atomos_config::schema::backup;
    let Some(backed) = config.backup.as_mut() else {
        return Ok(());
    };
    if let Some(hub) = backed.to.as_mut() {
        hub.key = Some(public_half(
            display,
            keys,
            &backup::pull_entry(&hub.name),
            absent,
        )?);
        hub.host_key = Some(public_half(
            display,
            keys,
            &backup::host_entry(&hub.name),
            absent,
        )?);
        backed.signer = Some(public_half(
            display,
            keys,
            &backup::signer_entry(&config.name.value),
            absent,
        )?);
    }
    if let Some(holding) = backed.holding.as_mut() {
        for source in &mut holding.sources {
            source.host_key = Some(public_half(
                display,
                keys,
                &backup::host_entry(&source.name),
                absent,
            )?);
            source.key = Some(public_half(
                display,
                keys,
                &backup::restore_entry(&source.name),
                absent,
            )?);
        }
    }
    Ok(())
}

/// The restore orders `atomos restore` wrote beside the machine's keys, in
/// `keys`, which the image carries (Q-300): none where it wrote none.
///
/// A file that cannot be read, a line that is no order, an order of a pool
/// the machine does not have or of a machine no hub backs up, and two of
/// one pool, each refused, naming the file and the command that writes it.
pub(crate) fn restoring(
    display: &str,
    config: &mut atomos_config::schema::Config,
    keys: &Path,
) -> Result<(), Error> {
    use atomos_config::schema::backup::{ORDER_FILE, Order};
    let file = keys.join(ORDER_FILE);
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    let mut orders: Vec<Order> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let order = Order::read(line).map_err(|unordered| {
            anyhow::anyhow!(
                "line {} of {} is no restore order: {}; `atomos restore` writes it",
                index + 1,
                file.display(),
                atomos_error::said(&unordered)
            )
        })?;
        let pool = order.pool().to_owned();
        if !config.pools.iter().any(|known| known.name.value == pool) {
            anyhow::bail!(
                "{} orders a restore of the pool {pool}, which {display} does not have:                  `atomos restore` writes it, for one of the machine's pools",
                file.display()
            );
        }
        if orders.iter().any(|earlier| earlier.pool() == pool) {
            anyhow::bail!(
                "{} holds two restore orders of the pool {pool}: `atomos restore` writes one                  a pool",
                file.display()
            );
        }
        orders.push(order);
    }
    match config.backup.as_mut() {
        Some(backed) if backed.to.is_some() => {
            backed.orders = orders;
            Ok(())
        }
        _ if orders.is_empty() => Ok(()),
        _ => anyhow::bail!(
            "{} orders a restore of {display}, which no hub backs up: there is nothing to              restore it from",
            file.display()
        ),
    }
}

/// The public half of the backup's key `entry`, as `authorized_keys` and
/// `known_hosts` take it: its type and key, without the comment.
fn public_half(
    display: &str,
    keys: &[&Path],
    entry: &str,
    absent: Absent,
) -> Result<String, Error> {
    let name = atomos_config::schema::backup::public_file(entry);
    for keys in keys {
        let file = keys.join(&name);
        match std::fs::read_to_string(&file) {
            Ok(public) => {
                let mut words = public.split_whitespace();
                return match (words.next(), words.next()) {
                    (Some(kind @ "ssh-ed25519"), Some(key)) => Ok(format!("{kind} {key}")),
                    _ => anyhow::bail!(
                        "{} is not the one public SSH key the build writes: `atomos key rotate \
                         backup --of {entry}` makes the key anew",
                        file.display()
                    ),
                };
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", file.display()));
            }
        }
    }
    if matches!(absent, Absent::MadeForTheRun(_)) {
        let made = atomos_engine::material::made("made for the run")
            .context("making a backup's key for the run")?;
        let mut words = made.public().split_whitespace();
        return Ok(format!(
            "{} {}",
            words.next().unwrap_or_default(),
            words.next().unwrap_or_default()
        ));
    }
    anyhow::bail!(
        "{display}: its backup is configured with the public half of {entry}, and {name} is not \
         where the build looks for it ({}), though the project's vault holds the key: `atomos \
         key rotate backup --of {entry}` makes it anew and writes it there",
        keys.iter()
            .map(|keys| keys.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A settings file, read and checked -- and held to who names the machine,
/// where `naming` says it, as the image does -- by the installer's one
/// reader ([`atomos_installer::installation::settings_parsed`]): where a
/// refusal is, the way every other error says it -- file, line and column (§6).
pub(crate) fn settings_read(
    path: &Path,
    naming: Option<atomos_settings::Naming>,
) -> Result<atomos_settings::Settings, Error> {
    let written = hand_written(path)?;
    atomos_installer::installation::settings_parsed(
        atomos_installer::installation::Settings {
            at: path,
            text: &written,
        },
        naming,
    )
    .map_err(|refused| anyhow::anyhow!(atomos_error::said(&refused)))
}

/// Of `places`, the machines `machines` names -- each, where it names any.
///
/// # Errors
///
/// A name that is no machine's of the project, which says the names.
pub(crate) fn chosen(places: Vec<Place>, machines: &[String]) -> Result<Vec<Place>, Error> {
    if machines.is_empty() {
        return Ok(places);
    }
    let named = |place: &Place| match place {
        Place::Machine { name, .. } => Some(name.clone()),
        Place::File(_) => None,
    };
    if let Some(unknown) = machines.iter().find(|machine| {
        !places
            .iter()
            .any(|place| named(place).as_ref() == Some(*machine))
    }) {
        anyhow::bail!(
            "the project has no machine called {unknown:?}; its machines are {}",
            places
                .iter()
                .filter_map(named)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(places
        .into_iter()
        .filter(|place| named(place).is_some_and(|name| machines.contains(&name)))
        .collect())
}

/// The project a command reads: the project beside what is `named` -- its
/// directory, or a machine's file in it -- or, where nothing is named, the
/// one in the working directory. Its file is what the vault and the
/// instance's keys are kept beside.
///
/// # Errors
///
/// No project there, which no configuration is without (Q-271).
pub(crate) fn found(named: Option<&Path>) -> Result<PathBuf, Error> {
    let Some(named) = named else {
        let project = Path::new(atomos_config::project::FILE);
        anyhow::ensure!(project.is_file(), no_project_here());
        return Ok(project.to_owned());
    };
    anyhow::ensure!(
        named.exists(),
        "no configuration at {}: name a project, its directory or one of its machines' files",
        named.display()
    );
    let directory = if named.is_dir() {
        named
    } else {
        crate::program::directory_of(named)
    };
    let project = directory.join(atomos_config::project::FILE);
    anyhow::ensure!(
        project.is_file(),
        "{} has no {} beside it, and a configuration is always a machine of a project \
         (Q-271): `atomos init` there makes one",
        named.display(),
        atomos_config::project::FILE
    );
    Ok(project)
}

/// The project and the words a vault verb was given: `wanted` words after a
/// project or one of its machines, or the words alone and the project
/// [`found`] in the working directory.
///
/// # Errors
///
/// No project there.
pub(crate) fn with_words(words: &[String], wanted: usize) -> Result<(PathBuf, &[String]), Error> {
    if words.len() > wanted {
        Ok((found(Some(Path::new(&words[0])))?, &words[1..]))
    } else {
        Ok((found(None)?, words))
    }
}

/// A file a person writes, read as the text it has to be.
///
/// Where it is not UTF-8, the line and column of the first byte that is not:
/// the standard library says only that there is one somewhere, and a file
/// saved in another encoding is usually right but for one accented letter.
pub(crate) fn hand_written(path: &Path) -> Result<String, Error> {
    hand_written_or(path, |error| {
        Error::new(error).context(format!("cannot read {}", path.display()))
    })
}

/// [`hand_written`], a file that cannot be read refused as `unread` says.
fn hand_written_or(
    path: &Path,
    unread: impl FnOnce(std::io::Error) -> Error,
) -> Result<String, Error> {
    finished_beside(path)?;
    let display = path.display();
    let bytes = std::fs::read(path).map_err(unread)?;
    let text = String::from_utf8(bytes).map_err(|error| {
        let before = error
            .as_bytes()
            .get(..error.utf8_error().valid_up_to())
            .and_then(|valid| std::str::from_utf8(valid).ok())
            .unwrap_or_default();
        let line = before.matches('\n').count() + 1;
        let column = before
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            + 1;
        anyhow::anyhow!(
            "{display}:{line}:{column}: not UTF-8 from here -- saved in another encoding, or \
             not text at all; save it as UTF-8"
        )
    })?;
    as_read(&display.to_string(), &text);
    Ok(text)
}

/// `text` kept as what the file `display` names was read as: the text a
/// refusal of it shows its lines from ([`failed`]), the last read of it --
/// a text changed before it is written, as an edit reads it, among them.
fn as_read(display: &str, text: &str) {
    READ.with_borrow_mut(|read| read.insert(display.to_owned(), text.to_owned()));
}

thread_local! {
    /// Every text this thread's reads read ([`as_read`]), by the name the
    /// commands give its file: where a refusal's lines are shown from
    /// ([`failed`]) -- the text the command read, never the file again.
    static READ: std::cell::RefCell<std::collections::BTreeMap<String, String>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// What this thread's reads found beside the files they read
/// ([`finished_beside`]), to be said once among the reading's reminders
/// ([`recovery_warnings`]): a command reads its configuration on one
/// thread.
#[derive(Default)]
struct Noted {
    /// The files writes cut short by a crash were finished with.
    finished: Vec<PathBuf>,
    /// The files under a name the editor writes that it did not write for
    /// this user, each once, however often it was found.
    foreign: BTreeSet<PathBuf>,
}

thread_local! {
    /// What this thread's reads found ([`Noted`]).
    static NOTED: std::cell::RefCell<Noted> = std::cell::RefCell::new(Noted::default());
}

/// Every write of several files that a crash cut short beside `path`
/// finished from its journal (`atomos_yaml_edit::recovered`, decision
/// 0101) -- before the file is read, so that what is read is the whole of
/// one write -- each file it finished noted, to be said; and every file
/// under a name the editor writes that it did not write for this user --
/// a project's directory comes from a repository -- left as it is, and
/// noted.
///
/// # Errors
///
/// A write cut short that cannot be finished, named, with what to do; and
/// this user's journal key refused or unread.
pub(crate) fn finished_beside(path: &Path) -> Result<(), Error> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let recovered = atomos_yaml_edit::recovered(directory)
        .with_context(|| format!("reading {}", path.display()))?;
    NOTED.with_borrow_mut(|noted| {
        noted.finished.extend(recovered.finished);
        noted.foreign.extend(recovered.foreign);
    });
    Ok(())
}

/// What the reads of this command found beside the files they read
/// ([`finished_beside`]), once: the notice of every file a write cut short
/// was finished with, and a warning of each file under a name the editor
/// writes that it did not write for this user.
pub(crate) fn recovery_warnings() -> Vec<Warning> {
    let noted = NOTED.with_borrow_mut(std::mem::take);
    let mut warnings = Vec::new();
    if !noted.finished.is_empty() {
        let files: Vec<String> = noted
            .finished
            .iter()
            .map(|file| file.display().to_string())
            .collect();
        warnings.push(Warning::new(
            &atomos_config::warnings::WRITE_FINISHED,
            format!(
                "a write that a crash cut short was finished as its journal recorded it, before \
                 anything was read: {} given the text it was to have",
                files.join(", ")
            ),
        ));
    }
    warnings.extend(noted.foreign.iter().map(|file| {
        Warning::new(
            &atomos_config::warnings::WRITE_FOREIGN,
            format!(
                "{}: not written by atomos for this user; ignored, remove it if it is not yours",
                file.display()
            ),
        )
    }));
    warnings
}

/// The variables of the configuration at `path`, its text `source` and
/// `display` as the commands name it, read and resolved (§14b) beside it:
/// the one way every file of a command is resolved -- and so, in a build
/// from a record (Q-328), the one place that takes them as the record names
/// those of the file `named`, the project's file and the file as the
/// project names it ([`TAKEN`]).
fn resolved(
    path: &Path,
    display: &str,
    source: &str,
    named: Option<(&Path, &str)>,
) -> Result<atomos_engine::variables::Resolved, Error> {
    let declared = atomos_config::schema::variables::declared(display, source)?;
    let recorded = TAKEN.get().map(|taken| taken.of(named));
    // No context of its own: the error starts with the file, line and column
    // of the variable, and says which variable and what it was doing.
    Ok(atomos_engine::variables::resolve(
        display,
        &declared,
        crate::program::directory_of(path),
        recorded.as_deref(),
    )?)
}

/// The record a build from one takes its variables from (Q-328), for the
/// whole invocation once [`located_from`] found the project: every file of
/// it resolved after -- by the build, by what the project derives, by what
/// its test reads -- takes its variables as the record names them, a
/// command's not run and a file's held to its digest. Of the process, as
/// an invocation is one build from one record (`--from-record` names one
/// machine), and never set by any other command.
static TAKEN: std::sync::OnceLock<Taken> = std::sync::OnceLock::new();

/// What [`TAKEN`] holds.
struct Taken {
    /// The project's file, as the command found it.
    project: PathBuf,
    /// Every variable the record names, with the file that declares it.
    variables: Vec<atomos_engine::manifest::Variable>,
}

impl Taken {
    /// The variables the record names of the file `named` -- the project's
    /// file, and the file as the project names it ([`Resolution::recorded`])
    /// -- its own, and none of another file's of one name: none of a file of
    /// no project's or of another project's, which the record names none of.
    fn of(&self, named: Option<(&Path, &str)>) -> Vec<atomos_engine::manifest::Variable> {
        // The project's file with every link followed, as the cache names
        // it: one project wherever it is named from.
        let ours = |project: &Path| project_named(project) == project_named(&self.project);
        let Some((_, file)) = named.filter(|(project, _)| ours(project)) else {
            return Vec::new();
        };
        self.variables
            .iter()
            .filter(|variable| variable.file == file)
            .cloned()
            .collect()
    }
}

/// Every finding a command raised, said together at the end of what it says
/// (decision 0042): each by its entry, its label its kind's
/// ([`Output::finding`]), or, where the configuration acknowledged it, grey,
/// as acknowledged and why (round 16).
pub(crate) fn warned(output: &Output, warnings: &[Said]) {
    for said in warnings {
        match &said.because {
            Some(because) => output.acknowledged(said.warning.entry, because),
            None => warn(output, &said.warning),
        }
    }
}

/// One finding, said by its entry.
pub(crate) fn warn(output: &Output, warning: &Warning) {
    output.finding(warning.entry, &warning.text);
}

/// Why a command failed, said as its last word (§5d rule 39): a
/// configuration's error as each diagnostic it is, under its entry's label
/// -- `error[value-refused]:`, the identifier said once, by the label
/// (roadmap M3.114) -- its line shown, masked, from the text the command
/// read (`atomos_config::diagnostic`), after what the layers above it add,
/// and how many there were after the last (D-20261225-0413-6); any other
/// failure whole, every cause once, as an error.
pub(crate) fn failed(output: &Output, error: &anyhow::Error) {
    let mut above: Vec<String> = Vec::new();
    for cause in error.chain() {
        if let Some(refused) = cause.downcast_ref::<atomos_config::error::Error>() {
            let source = |file: &str| READ.with_borrow(|read| read.get(file).cloned());
            let diagnostics = refused.diagnostics();
            for diagnostic in &diagnostics {
                let rendered = diagnostic.rendered(&source);
                above.push(rendered.header);
                output.diagnostic(diagnostic.entry, &above.join(": "), &rendered.body);
                above.pop();
            }
            output.error(&counted(diagnostics.len()));
            return;
        }
        above.push(cause.to_string());
    }
    output.error(&atomos_error::said(error.as_ref()));
}

/// How many refusals were said, as the last line after them says it.
fn counted(refusals: usize) -> String {
    match refusals {
        1 => "refused: 1 refusal above".to_owned(),
        many => format!("refused: {many} refusals above, each of them to mend"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_config::warnings::{self, Said, Warning};
    use proptest::strategy::Strategy as _;

    use super::{
        Absent, Place, READ, Reading, backing_up, checked, hand_written, linking,
        named_by_its_file, places, project_cache, project_read, restoring, warned,
    };

    /// Verifies: REQ-BUILD-16. Technique: partition -- a machine of a
    /// project, a file of its own. Oracle: the machine's entry.
    ///
    /// A machine is known by its name in its project, which `atomos diff`
    /// pairs two projects' machines by; a file of its own has none.
    #[test]
    fn a_machine_is_named_by_its_entry_and_a_file_of_its_own_by_nothing() {
        let machine = super::machine_at(
            Path::new("atomos.project.yaml"),
            "gw",
            Path::new("gateway.atomos.yaml"),
        );
        assert_eq!(machine.name(), Some("gw"));
        assert_eq!(Place::File(PathBuf::from("gw.img")).name(), None);
    }

    /// The machine `name` of the project whose file is `project`, as a
    /// command that reads the project anew has it.
    fn assembled(project: &Path, name: &str) -> atomos_config::schema::Config {
        super::resolution(project)
            .and_then(|project| Ok(project.machine(name)?.config.clone()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
    }

    /// The journal of one write, `id`, under `key`, in `directory`: the
    /// project's file there given `after` where it holds `before`, its new
    /// text written beside it.
    fn journal_of(
        key: &atomos_yaml_edit::JournalKey,
        (directory, id): (&Path, &str),
        (before, after): (&str, &str),
    ) {
        let project = directory.join("atomos.project.yaml");
        let staged = format!(".atomos-edit.{id}.joined.atomos.project.yaml");
        std::fs::write(directory.join(&staged), after).expect("written");
        let digest =
            |text: &str| hex::encode(atomos_cryptography::digest::content(text.as_bytes()));
        let text = format!(
            "atomos-edit-journal\n{} {} {} {}\n",
            hex::encode(project.as_os_str().as_encoded_bytes()),
            hex::encode(&staged),
            digest(before),
            digest(after),
        );
        let journal = atomos_yaml_edit::Journal::read(Path::new("journal"), text.as_bytes())
            .expect("a journal")
            .sealed(key, directory, id)
            .expect("sealed");
        std::fs::write(
            directory.join(format!(".atomos-edit.{id}.journal")),
            journal,
        )
        .expect("written");
    }

    #[test]
    fn a_refusal_shows_the_text_that_was_read_and_not_the_file_on_disk() {
        // An edit reads the project's file as it would be, before it is
        // written: a refusal of that text shows that text's line.
        let at = tempfile::Builder::new()
            .prefix("atomos-reading-as-read-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = at.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: on-disk
",
        )
        .expect("written");
        let display = project.display().to_string();
        hand_written(&project).expect("read");
        let changed = "name: as-it-would-be
domian: x
";
        project_read(&project, &display, changed).expect_err("refused");
        let shown = READ.with_borrow(|read| read.get(&display).cloned());
        assert_eq!(shown.as_deref(), Some(changed));
    }

    #[test]
    fn a_write_cut_short_beside_a_file_is_finished_before_it_is_read_and_said_once() {
        let at = tempfile::Builder::new()
            .prefix("atomos-reading-finished-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = std::fs::canonicalize(at.path()).expect("a directory");
        let project = directory.join("atomos.project.yaml");
        std::fs::write(&project, "name: before\n").expect("written");
        // The user's own journal key, as every write of theirs makes it.
        let key = atomos_yaml_edit::Keyring::of_user()
            .made()
            .expect("this user's journal key");
        let id = key.identity().expect("a write's name");
        journal_of(&key, (&directory, &id), ("name: before\n", "name: after\n"));
        assert_eq!(hand_written(&project).expect("read"), "name: after\n");
        let said = super::recovery_warnings();
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].entry.id, "write-finished");
        assert!(
            said[0].text.contains(&project.display().to_string()),
            "{}",
            said[0].text
        );
        assert_eq!(super::recovery_warnings(), Vec::new());
        // A journal planted with digests that fit the file, sealed under a
        // key that is not this user's, and one that is no journal at all:
        // the file stays as it is, the read goes on, and each file is said
        // once, however often it is read past, and left.
        let planted = atomos_yaml_edit::JournalKey::generated().expect("another key");
        let planted_id = planted.identity().expect("a write's name");
        journal_of(
            &planted,
            (&directory, &planted_id),
            ("name: after\n", "name: planted\n"),
        );
        let malformed = directory.join(".atomos-edit.1-2.journal");
        std::fs::write(&malformed, "no journal\n").expect("written");
        for _ in 0..2 {
            assert_eq!(hand_written(&project).expect("read"), "name: after\n");
        }
        let said = super::recovery_warnings();
        let foreign = [
            malformed,
            directory.join(format!(
                ".atomos-edit.{planted_id}.joined.atomos.project.yaml"
            )),
            directory.join(format!(".atomos-edit.{planted_id}.journal")),
        ];
        assert_eq!(said.len(), foreign.len(), "{said:?}");
        for (said, file) in said.iter().zip(&foreign) {
            assert_eq!(said.entry.id, "write-foreign");
            assert_eq!(
                said.text,
                format!(
                    "{}: not written by atomos for this user; ignored, remove it if it is not \
                     yours",
                    file.display()
                )
            );
            assert!(file.exists(), "{}", file.display());
        }
        // One of the user's own that cannot be finished -- the file was
        // changed after the crash -- refuses the read, naming it.
        let id = key.identity().expect("a write's name");
        journal_of(&key, (&directory, &id), ("name: other\n", "name: new\n"));
        let refused = hand_written(&project).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(&format!(".atomos-edit.{id}.journal records a write")),
            "{said}"
        );
        // A bare name is a file of the working directory.
        super::finished_beside(Path::new("atomos.project.yaml")).expect("nothing cut short");
    }

    #[test]
    fn a_file_of_no_project_caps_no_cache() {
        // The prober's configuration, the one file built alone: no project,
        // so no `cache.size` and no project its roots are of -- the
        // operator's cap alone holds.
        let place = Place::File(PathBuf::from("/nowhere/prober.atomos.yaml"));
        assert_eq!(project_cache(&place), None);
    }

    #[test]
    fn a_machine_s_inputs_are_the_variables_its_configuration_holds_read_beside_its_file() {
        // Requirement: decision 0282 T4 and the manifest's `variables` (the
        // values substituted into this machine's configuration); a file's
        // variables are read beside that file. Technique: state over a
        // project of two machines, one file below the project's, with a
        // project variable each uses, one only `b` uses, and one the
        // project's own file uses; oracle: each machine's variables by name
        // and the value read beside `b`'s file, not the project's.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let choices = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: two\ndescription: \"two of ${edition}\"\nsites:\n  - name: office\n    \
             timezone: UTC\n    people: 1\nmachines:\n  - name: a\n    instances: one\n  - name: \
             b\n    instances: one\n    file: machines/b.atomos.yaml\nproprietary: \
             true\nretention:\n  security_evidence: 90d\nvariables:\n  - name: edition\n    value: one\n  - name: shared\n    value: \
             s\n  - name: rev\n    value: r\norganisation: Example Studio\ntitle: Two \
             machines\nlanguage: en\n",
        )
        .expect("written");
        std::fs::write(
            at.join("a.atomos.yaml"),
            format!("{choices}description: \"a ${{shared}}\"\n"),
        )
        .expect("written");
        std::fs::create_dir(at.join("machines")).expect("made");
        std::fs::write(at.join("VERSION"), "the project's").expect("written");
        std::fs::write(at.join("machines/VERSION"), "b's own").expect("written");
        std::fs::write(
            at.join("machines/b.atomos.yaml"),
            format!(
                "variables:\n  - name: version\n    file: VERSION\n{choices}description: \"b \
                 ${{shared}} ${{rev}} ${{version}}\"\n"
            ),
        )
        .expect("written");
        let project = super::resolution(&at.join("atomos.project.yaml"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let assembled = project
            .machines()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let names = |machine: &super::Machine| -> Vec<String> {
            machine
                .variables
                .iter()
                .map(|filled| filled.name.clone())
                .collect()
        };
        assert_eq!(names(&assembled[0]), ["edition", "shared"]);
        assert_eq!(
            names(&assembled[1]),
            ["edition", "shared", "rev", "version"]
        );
        assert_eq!(
            assembled[1]
                .config
                .description
                .as_ref()
                .map(|description| description.value.as_str()),
            Some("b s r b's own")
        );
    }

    /// A project of four machines in three files at `at` -- `a`, with no
    /// variable; `b` below the project's directory, with one a file fills;
    /// the router pair `gw`, two machines of one file, with one a command
    /// fills that leaves a file of its own in `runs` each time it runs --
    /// the project's own file with a literal. Answers the project's file and
    /// `runs`.
    fn a_project_of_three_files(at: &Path) -> (PathBuf, PathBuf) {
        let choices = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
        let project = at.join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: two\ndescription: \"two of ${edition}\"\nsites:\n  - name: office\n    \
             timezone: UTC\n    people: 1\nmachines:\n  - name: a\n    instances: one\n  - name: \
             b\n    instances: one\n    file: machines/b.atomos.yaml\n  - name: gw\n    \
             instances: pair\nproprietary: true\nretention:\n  security_evidence: \
             90d\nvariables:\n  - name: edition\n    value: one\norganisation: Example \
             Studio\ntitle: Three machines\nlanguage: en\n",
        )
        .expect("written");
        std::fs::write(
            at.join("a.atomos.yaml"),
            format!("{choices}description: a\n"),
        )
        .expect("written");
        std::fs::create_dir(at.join("machines")).expect("made");
        std::fs::write(at.join("machines/VERSION"), "b's own").expect("written");
        std::fs::write(
            at.join("machines/b.atomos.yaml"),
            format!(
                "variables:\n  - name: version\n    file: VERSION\n{choices}description: \"b \
                 ${{version}}\"\n"
            ),
        )
        .expect("written");
        let runs = at.join("runs");
        std::fs::create_dir(&runs).expect("made");
        std::fs::write(
            at.join("gw.atomos.yaml"),
            format!(
                "variables:\n  - name: serial\n    command: [/usr/bin/mktemp, -p, {}]\n\
                 {choices}description: \"gw ${{serial}}\"\n",
                runs.display()
            ),
        )
        .expect("written");
        (project, runs)
    }

    /// The variable `name` of `file`, as a record names it.
    fn recorded_as(
        file: &str,
        name: &str,
        from: &str,
        (value, sha256): (atomos_json::Value, Option<String>),
    ) -> atomos_engine::manifest::Variable {
        atomos_engine::manifest::Variable {
            file: file.to_owned(),
            name: name.to_owned(),
            from: from.to_owned(),
            value,
            sha256,
        }
    }

    /// Verifies: REQ-BUILD-708, REQ-BUILD-717. Technique: equivalence
    /// partitioning over a file of the project -- its own, a machine's below
    /// it, a machine's that declares none, a router pair's one file of two
    /// machines -- and over a variable's origin: a literal, a file, a
    /// command. Oracle: Q-328 and §14b -- the record names every variable
    /// the reading filled, once, of every file, each with the file as the
    /// project names it, a file's by its SHA-256 alone; a pair's command
    /// runs once for both members.
    #[test]
    fn the_record_names_every_file_s_variables_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let (project, runs) = a_project_of_three_files(directory.path());
        let recorded = super::resolution(&project)
            .and_then(|project| project.recorded())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let ran: Vec<String> = std::fs::read_dir(&runs)
            .expect("its runs")
            .map(|entry| entry.expect("a run").path().display().to_string())
            .collect();
        assert_eq!(ran.len(), 1, "the pair's command runs once: {ran:?}");
        assert_eq!(
            recorded,
            [
                recorded_as(
                    "atomos.project.yaml",
                    "edition",
                    "a literal",
                    (atomos_json::json!("one"), None)
                ),
                recorded_as(
                    "machines/b.atomos.yaml",
                    "version",
                    "the file VERSION",
                    (
                        atomos_json::Value::Null,
                        Some(hex::encode(atomos_cryptography::digest::content(
                            b"b's own"
                        )))
                    )
                ),
                recorded_as(
                    "gw.atomos.yaml",
                    "serial",
                    &format!("/usr/bin/mktemp -p {}", runs.display()),
                    (atomos_json::json!(ran[0]), None)
                ),
            ]
        );
    }

    /// Verifies: REQ-BUILD-708, REQ-BUILD-696. Technique: fault injection
    /// -- a reading that dropped what it resolved would leave the build's
    /// check of what the machines need of each other (Q-464) nothing to
    /// judge, and the check meets everything without one. Oracle: §14b and
    /// Q-464 -- the machine of a project, read as a build reads it, carries
    /// the one resolution of every file of its project, and it names every
    /// machine of it, the one read and the other.
    #[test]
    fn a_machine_s_reading_keeps_the_resolution_of_its_whole_project() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (project, _) = a_project_of_three_files(at);
        // The project without its pair, whose file provides no network for
        // its two members to share and so assembles into no machine.
        let text = std::fs::read_to_string(&project).expect("the project");
        let pair = "  - name: gw\n    instances: pair\n";
        assert!(text.contains(pair), "{text}");
        std::fs::write(&project, text.replace(pair, "")).expect("written");
        std::fs::remove_file(at.join("gw.atomos.yaml")).expect("the pair's file gone");
        let place = super::machine_of(&project, "a");
        let route = atomos_output::Output::new(false).route("Read a machine of a project");
        let reading = Reading::on(&route);
        checked(&place, &route, &reading)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let Place::Machine { project, .. } = &place else {
            panic!("a machine of its project");
        };
        let machines: Vec<&str> = project
            .machines()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
            .iter()
            .map(|machine| machine.name.as_str())
            .collect();
        assert_eq!(machines, ["a", "b"]);
    }

    /// Verifies: REQ-BUILD-708. Technique: equivalence partitioning over the
    /// file a build from a record asks for -- the project's, named from
    /// another spelling of its path or through a link to its directory; a
    /// machine's below it; one the record names nothing of; one of another
    /// project; one of no project. Oracle: Q-328 -- a build from a record
    /// hands each file of its project the record's variables of that file,
    /// and no other's.
    #[test]
    fn a_build_from_a_record_hands_each_file_its_own_variables() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let (project, _) = a_project_of_three_files(at);
        let edition = recorded_as(
            atomos_config::project::FILE,
            "edition",
            "a literal",
            (atomos_json::json!("one"), None),
        );
        let version = recorded_as(
            "machines/b.atomos.yaml",
            "version",
            "the file VERSION",
            (atomos_json::Value::Null, Some("0a".repeat(32))),
        );
        let taken = super::Taken {
            project: project.clone(),
            variables: vec![edition.clone(), version.clone()],
        };
        let spelled = at.join("machines/../atomos.project.yaml");
        assert_eq!(
            taken.of(Some((&spelled, atomos_config::project::FILE))),
            [edition]
        );
        assert_eq!(
            taken.of(Some((&project, "machines/b.atomos.yaml"))),
            std::slice::from_ref(&version)
        );
        assert_eq!(taken.of(Some((&project, "a.atomos.yaml"))), Vec::new());
        // Through a link to the project's directory: the same project.
        let linked = tempfile::tempdir().expect("a directory for the link");
        let link = linked.path().join("project");
        std::os::unix::fs::symlink(at, &link).expect("linked");
        assert_eq!(
            taken.of(Some((
                &link.join("atomos.project.yaml"),
                "machines/b.atomos.yaml"
            ))),
            [version]
        );
        // Another project's file of the same name, and a file of none: the
        // record names nothing of either.
        let elsewhere = tempfile::tempdir().expect("another directory");
        let other = elsewhere.path().join("atomos.project.yaml");
        assert_eq!(
            taken.of(Some((&other, atomos_config::project::FILE))),
            Vec::new()
        );
        assert_eq!(taken.of(None), Vec::new());
    }

    #[test]
    fn a_machine_of_a_project_is_its_project_s_wherever_it_is_built_from() {
        let directory = tempfile::tempdir().expect("a directory");
        let real = std::fs::canonicalize(directory.path()).expect("there");
        std::fs::write(
            real.join("atomos.project.yaml"),
            "name: office\nmachines:\n  - name: gw\n    instances: one\n",
        )
        .expect("written");
        std::os::unix::fs::symlink(&real, real.join("linked")).expect("linked");
        let machine = |project: PathBuf| super::machine_of(&project, "gw");
        // Its file through a link, and its name as the file says it.
        assert_eq!(
            project_cache(&machine(real.join("linked/atomos.project.yaml"))),
            Some((
                atomos_cache::roots::Project {
                    file: real.join("atomos.project.yaml"),
                    name: "office".to_owned(),
                },
                None
            )),
            "through a link"
        );
        // One that is not there is where it would be, and does not read.
        let gone = real.join("gone/atomos.project.yaml");
        assert_eq!(super::project_named(&gone), gone);
        assert!(super::resolution(&gone).is_err());
        // And a path that is none stays as it is.
        assert_eq!(super::project_named(Path::new("")), PathBuf::new());
    }

    #[test]
    fn each_finding_is_said_once_by_its_entry_or_as_acknowledged() {
        // Requirement: every finding a command raised is said, by its entry
        // or grey with the configuration's reason (decision 0042, round
        // 16). Technique: one of each saying -- information, operational,
        // acknowledged. Oracle: nothing is refused on the way; the labels
        // are atomos-output's to test.
        let said = |entry, because: Option<&str>| Said {
            warning: Warning::new(entry, "what it says"),
            because: because.map(str::to_owned),
            lapsed: None,
        };
        let all = [
            said(&warnings::PACKAGE_UNIT_DISABLED, None),
            said(&warnings::ARCHIVE_NOT_ASKED, None),
            said(
                &warnings::BELOW_RECOMMENDED_MEMORY,
                Some("the console is remote"),
            ),
        ];
        warned(&atomos_output::Output::new(false), &all);
    }

    #[test]
    fn a_machine_keeps_its_own_keys_below_the_instance_s() {
        // Two machines of one project are two identities; the internal CA's
        // root is the whole instance's, above them.
        let machine = super::machine_at(
            Path::new("office/atomos.project.yaml"),
            "gw01",
            Path::new("office/gw01.atomos.yaml"),
        );
        assert_eq!(machine.keys(), Path::new("office/atomos.project.keys/gw01"));
        assert_eq!(
            machine.shared_keys(),
            Path::new("office/atomos.project.keys")
        );
        assert_eq!(machine.home(), Path::new("office/atomos.project.yaml"));
        // Its project's file, which its project's tests' files are read
        // beside (roadmap M3.151); a file of its own has none.
        assert_eq!(
            machine.project(),
            Some(Path::new("office/atomos.project.yaml"))
        );
        let single = Place::File(PathBuf::from("gw.atomos.yaml"));
        assert_eq!(single.project(), None);
        assert_eq!(single.keys(), single.shared_keys());
        // The root where `--keys` holds one, else beside the project.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-root-in-")
            .tempdir()
            .expect("a directory of the test's own");
        let given = temporary.path().to_path_buf();
        assert_eq!(machine.root_in(None), machine.shared_keys());
        assert_eq!(machine.root_in(Some(&given)), machine.shared_keys());
        std::fs::write(given.join("ca-root.crt"), "a root").expect("written");
        assert_eq!(machine.root_in(Some(&given)), given);
    }

    #[test]
    fn atomos_s_own_file_is_the_one_machine_of_a_project_of_nothing_else() {
        // The prober's file, with no project beside it: read as the one
        // machine of a project that declares nothing else, called as its
        // file is named.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-own-file-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("prober.atomos.yaml");
        std::fs::write(&file, "target: vm\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        let place = Place::File(file.clone());
        assert_eq!(place.home(), file);
        let route = atomos_output::Output::new(false).route("Read atomos's own file");
        let reading = Reading::on(&route);
        let (_, read) = checked(&place, &route, &reading).expect("it reads");
        assert_eq!(read.config.name.value, "prober");
        assert!(read.unused.is_empty(), "{:?}", read.unused);
        // A file not named as a machine's is called as it is named.
        assert_eq!(named_by_its_file(Path::new("x/gw.yaml")), "gw.yaml");
        assert_eq!(named_by_its_file(Path::new("/")), "");
    }

    /// Verifies: REQ-BUILD-708. Technique: equivalence partitioning -- a
    /// configuration of no project, its variables a literal and a file.
    /// Oracle: Q-328 -- the record names every variable the reading filled,
    /// a file of no project's by its own name, a file's value by its SHA-256
    /// alone.
    #[test]
    fn the_record_names_a_lone_file_s_variables_by_its_own_name() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-lone-record-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("kiosk.atomos.yaml");
        std::fs::write(temporary.path().join("SEAT"), "front").expect("written");
        std::fs::write(
            &file,
            "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\nvariables:\n  \
             - name: hall\n    value: east\n  - name: seat\n    file: SEAT\ndescription: \
             \"${hall} ${seat}\"\n",
        )
        .expect("a configuration");
        let route = atomos_output::Output::new(false).route("Read a configuration alone");
        let reading = Reading::on(&route);
        let (_, read) = checked(&Place::File(file), &route, &reading)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        assert_eq!(
            read.recorded,
            [
                recorded_as(
                    "kiosk.atomos.yaml",
                    "hall",
                    "a literal",
                    (atomos_json::json!("east"), None)
                ),
                recorded_as(
                    "kiosk.atomos.yaml",
                    "seat",
                    "the file SEAT",
                    (
                        atomos_json::Value::Null,
                        Some(hex::encode(atomos_cryptography::digest::content(b"front")))
                    )
                ),
            ]
        );
    }

    #[test]
    fn an_image_is_one_whatever_is_beside_it_and_a_configuration_never_alone() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-places-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let image = at.join("image.qcow2");
        std::fs::write(&image, b"QFI\xfb\0\0\0\x03").expect("an image");
        let single = at.join("gw.atomos.yaml");
        std::fs::write(&single, "target: vm\n").expect("a configuration");
        let alone = places(Some(&image)).expect("an image alone");
        assert!(matches!(alone.as_slice(), [Place::File(file)] if *file == image));
        let refused = places(Some(&single)).map_err(|error| atomos_error::said(error.as_ref()));
        assert!(
            refused.as_ref().is_err_and(|error| error.contains("Q-271")),
            "{refused:?}"
        );
        // Beside a project, the image is still an image.
        std::fs::write(
            at.join(atomos_config::project::FILE),
            "name: x\nsites:\n  - name: here\n    timezone: UTC\n    people: 4\nmachines:\n  - name: gw\n    \
             instances: one\n",
        )
        .expect("a project");
        let beside = places(Some(&image)).expect("an image beside a project");
        assert!(matches!(beside.as_slice(), [Place::File(file)] if *file == image));
    }

    #[test]
    fn a_file_in_another_encoding_is_refused_where_it_stops_being_text() {
        let file = tempfile::Builder::new()
            .prefix("atomos-latin1-")
            .suffix(".yaml")
            .tempfile()
            .expect("a file of the test's own");
        let path = file.path();
        std::fs::write(path, b"name: x\ndescription: caf\xe9\n").expect("written");
        let why = hand_written(path)
            .map_err(|error| atomos_error::said(error.as_ref()))
            .expect_err("Latin-1 is not UTF-8");
        assert!(
            why.starts_with(&format!("{}:2:17: not UTF-8", path.display())),
            "{why}"
        );
    }

    /// Berlin's and Hamburg's gateways, linked (Q-274), as a project in a
    /// directory of the test's own; that directory, and the project's file.
    fn linked_project(case: &str) -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-cli-linked-{case}-"))
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: \
             lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: lan-ham\n    range: \
             192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    instances: one\n  - \
             name: gw-hamburg\n    instances: one\nlinks:\n  - name: ber-ham\n    between: \
             [gw-berlin, gw-hamburg]\n",
        )
        .expect("a project");
        for (machine, lan, uplink, address) in [
            ("gw-berlin", "lan-ber", "uplink-ber", "dhcp"),
            (
                "gw-hamburg",
                "lan-ham",
                "uplink-ham",
                "198.51.100.20/24\n    gateway: 198.51.100.1",
            ),
        ] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!(
                    "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
                     consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
                     149.112.112.112]\nvault:\n  unlock: passphrase\n"
                ),
            )
            .expect("a machine");
        }
        let project = at.join("atomos.project.yaml");
        atomos_config::recommended::write(&project).expect("its choices written");
        (temporary, project)
    }

    #[test]
    fn a_link_s_other_end_is_known_by_the_public_half_written_beside_the_project() {
        let (_directory, project) = linked_project("ends");
        let keys = project.with_file_name("keys");
        let shared = project.with_file_name("shared");
        std::fs::create_dir_all(&keys).expect("a keys directory");
        std::fs::create_dir_all(&shared).expect("another");
        let file = "wireguard-ber-ham-gw-hamburg.pub";
        let linked = |keys: &[&Path]| {
            let mut config = assembled(&project, "gw-berlin");
            linking("gw-berlin", &mut config, keys, Absent::Refused)
                .map(|()| config.links[0].peer.key.clone())
        };
        // In none of the places it is looked for: the command that makes it
        // anew.
        let said = format!("{:#}", linked(&[&keys, &shared]).expect_err("not there"));
        assert!(
            said.contains(file) && said.contains("`atomos key rotate wireguard --of ber-ham`"),
            "{said}"
        );
        // For a run of the recipes alone: a key made for the run, a new one
        // each time.
        let made = || {
            let mut config = assembled(&project, "gw-berlin");
            linking(
                "gw-berlin",
                &mut config,
                &[&keys],
                Absent::MadeForTheRun(crate::recipes::NothingShipped::for_a_test()),
            )
            .expect("made");
            config.links[0].peer.key.clone().expect("bound")
        };
        let (one, other) = (made(), made());
        assert!(atomos_config::schema::wireguard::public_key(&one), "{one}");
        assert_ne!(one, other, "made for each run");
        // Something there that is no key.
        std::fs::write(shared.join(file), "not a key\n").expect("written");
        let said = format!("{:#}", linked(&[&keys, &shared]).expect_err("no key"));
        assert!(
            said.starts_with(&shared.join(file).display().to_string())
                && said.contains("`atomos key rotate wireguard --of ber-ham`"),
            "{said}"
        );
        // A key, in the second place: found there.
        let public = "BgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCU=";
        std::fs::write(shared.join(file), format!("{public}\n")).expect("written");
        assert_eq!(
            linked(&[&keys, &shared]).expect("linked"),
            Some(public.to_owned())
        );
        // And a place that cannot be read is said, not passed over.
        std::fs::create_dir(keys.join(file)).expect("a folder");
        let said = format!("{:#}", linked(&[&keys, &shared]).expect_err("unread"));
        assert!(
            said.starts_with(&format!("reading {}", keys.join(file).display())),
            "{said}"
        );
    }

    /// A site of two -- `keeper`, whose pool holds the backups, and `files`,
    /// which it pulls (Q-454) -- in a directory of the test's own; that
    /// directory, and the project's file.
    fn backed_up_project() -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-backed-up-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nnetworks:\n  \
             - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
             keeper\n    instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for (machine, address, pool) in [
            ("keeper", "10.9.0.2", "    holds: [backups]\n"),
            (
                "files",
                "10.9.0.20",
                "    encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n",
            ),
        ] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!(
                    "networks:\n  - network: lab\n    address: {address}\nvault:\n  unlock: \
                     passphrase\npools:\n  - name: data\n    disks: 2\n{pool}"
                ),
            )
            .expect("a machine");
        }
        let project = at.join("atomos.project.yaml");
        atomos_config::recommended::write(&project).expect("its choices written");
        (temporary, project)
    }

    #[test]
    fn a_restore_order_beside_the_machine_s_keys_is_carried_and_one_that_cannot_be_refused() {
        let (_directory, project) = backed_up_project();
        let keys = project.with_file_name("files-keys");
        std::fs::create_dir_all(&keys).expect("a keys directory");
        let order = keys.join("restore.order");
        let restored = |name: &str| {
            let mut config = assembled(&project, name);
            restoring(name, &mut config, &keys).map(|()| config.backup)
        };
        // None written: nothing carried.
        let none = restored("files").expect("read").expect("pulled");
        assert_eq!(none.orders, []);
        std::fs::write(
            &order,
            "# Written by atomos restore.\nrestore data 20261215T103000Z 20261214T020000Z\n",
        )
        .expect("written");
        let carried = restored("files").expect("read").expect("pulled");
        assert_eq!(
            carried
                .orders
                .iter()
                .map(atomos_config::schema::backup::Order::line)
                .collect::<Vec<_>>(),
            ["restore data 20261215T103000Z 20261214T020000Z"]
        );
        for (written, said) in [
            ("restore data yesterday newest\n", "line 1 of"),
            (
                "restore tank 20261215T103000Z newest\n",
                "the pool tank, which files",
            ),
            (
                "restore data 20261215T103000Z newest\nconfirm data 20261215T103000Z\n",
                "two restore orders of the pool data",
            ),
        ] {
            std::fs::write(&order, written).expect("written");
            let said_here = format!("{:#}", restored("files").expect_err(written));
            assert!(said_here.contains(said), "{said_here}");
        }
        // The hub: no hub backs it up, so nothing restores it.
        std::fs::write(&order, "restore data 20261215T103000Z newest\n").expect("written");
        let said = format!("{:#}", restored("keeper").expect_err("a hub"));
        assert!(said.contains("which no hub backs up"), "{said}");
        // And a place that cannot be read is said, not passed over.
        std::fs::remove_file(&order).expect("removed");
        std::fs::create_dir(&order).expect("a folder");
        let said = format!("{:#}", restored("files").expect_err("unread"));
        assert!(said.starts_with("reading "), "{said}");
    }

    #[test]
    fn both_ends_of_a_backup_are_configured_with_the_public_halves_written_beside_the_project() {
        let (_directory, project) = backed_up_project();
        let keys = project.with_file_name("keys");
        std::fs::create_dir_all(&keys).expect("a keys directory");
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let backed = |name: &str| {
            let mut config = assembled(&project, name);
            backing_up(name, &mut config, &[&keys], Absent::Refused).map(|()| config.backup)
        };
        // In none of the places it is looked for: the command that makes it.
        let said = format!("{:#}", backed("files").expect_err("not there"));
        assert!(
            said.contains("backup-pull-keeper.pub")
                && said.contains("`atomos key rotate backup --of backup_pull_keeper`"),
            "{said}"
        );
        // For a run of the recipes alone: each half made for the run, as the
        // build writes one, without its comment.
        let mut config = assembled(&project, "files");
        backing_up(
            "files",
            &mut config,
            &[&keys],
            Absent::MadeForTheRun(crate::recipes::NothingShipped::for_a_test()),
        )
        .expect("made");
        let made = config
            .backup
            .expect("backed up")
            .to
            .expect("a hub")
            .key
            .expect("bound");
        let words: Vec<&str> = made.split(' ').collect();
        assert!(
            matches!(words.as_slice(), ["ssh-ed25519", key] if key.starts_with("AAAAC3NzaC1lZDI1NTE5")),
            "{made}"
        );
        // Something there that is no key: refused, naming it.
        std::fs::write(keys.join("backup-pull-keeper.pub"), "not a key\n").expect("written");
        let said = format!("{:#}", backed("files").expect_err("no key"));
        assert!(
            said.starts_with(&keys.join("backup-pull-keeper.pub").display().to_string()),
            "{said}"
        );
        // Each half as the build wrote it, its comment left behind.
        for file in [
            "backup-pull-keeper.pub",
            "backup-host-keeper.pub",
            "backup-host-files.pub",
            "backup-restore-files.pub",
            "backup-signer-files.pub",
        ] {
            std::fs::write(keys.join(file), format!("{key} {file}\n")).expect("written");
        }
        let sent = backed("files").expect("read").expect("pulled");
        assert_eq!(sent.signer.as_deref(), Some(key));
        let hub = sent.to.expect("a hub");
        assert_eq!(
            (hub.key.as_deref(), hub.host_key.as_deref()),
            (Some(key), Some(key))
        );
        let held = backed("keeper").expect("read").expect("a hub");
        let source = &held.holding.expect("holding").sources[0];
        assert_eq!(
            (source.key.as_deref(), source.host_key.as_deref()),
            (Some(key), Some(key))
        );
        // A machine of no backup is told nothing.
        let mut config = assembled(&project, "files");
        config.backup = None;
        backing_up("files", &mut config, &[&keys], Absent::Refused).expect("nothing to read");
        // And a place that cannot be read is said, not passed over.
        std::fs::remove_file(keys.join("backup-pull-keeper.pub")).expect("removed");
        std::fs::create_dir(keys.join("backup-pull-keeper.pub")).expect("a folder");
        let said = format!("{:#}", backed("files").expect_err("unread"));
        assert!(said.starts_with("reading "), "{said}");
    }

    /// The files a command of `name`'s made in `at`'s `runs/<name>`, each
    /// once it ran (`mktemp`, below): how often it ran.
    fn ran(at: &Path, name: &str) -> usize {
        std::fs::read_dir(at.join("runs").join(name)).map_or(0, Iterator::count)
    }

    /// `variables` declaring `name`, whose command makes a file of its own
    /// in `runs/<runs>` beside the file -- `mktemp`, which makes one each
    /// time it runs and says its name: a value that moves -- that
    /// directory made.
    fn counted(at: &Path, name: &str, runs: &str) -> String {
        std::fs::create_dir_all(at.join("runs").join(runs)).expect("made");
        format!("variables:\n  - name: {name}\n    command: [/usr/bin/mktemp, -p, runs/{runs}]\n")
    }

    /// A project of `machines` in `at`, its file declaring `stamp` and each
    /// machine's file `own`, both [`counted`], every machine's description
    /// saying both. Answers the project's file.
    fn counting(at: &Path, machines: &[&str]) -> PathBuf {
        let project = at.join("atomos.project.yaml");
        let entries = machines
            .iter()
            .map(|machine| format!("  - name: {machine}\n    instances: one\n"))
            .collect::<Vec<_>>()
            .concat();
        std::fs::write(
            &project,
            format!(
                "name: counted\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n{entries}"
            ),
        )
        .expect("a project");
        for machine in machines {
            std::fs::write(at.join(format!("{machine}.atomos.yaml")), "").expect("a machine");
        }
        // Their choices first: what writes them reads the files without
        // their variables' values, which a `${name}` in them needs.
        atomos_config::recommended::write(at).expect("their choices written");
        let mut text = std::fs::read_to_string(&project).expect("the project");
        text.push_str(&counted(at, "stamp", "project"));
        std::fs::write(&project, text).expect("its variable");
        for machine in machines {
            let file = at.join(format!("{machine}.atomos.yaml"));
            let mut text = std::fs::read_to_string(&file).expect("the machine");
            text.push_str(&counted(at, "own", machine));
            text.push_str("description: \"${stamp} ${own}\"\n");
            std::fs::write(&file, text).expect("its variable");
        }
        project
    }

    /// Verifies: REQ-BUILD-696. Technique: partition over the number of a
    /// project's machines -- one, two, many -- and state transition over
    /// every way a command asks of its project: found, each machine read
    /// and checked on a route of its own as validate and build read it,
    /// every one asked again, each by its name and one it does not have, its
    /// needs in the project, its workloads, its form in a message. Oracle:
    /// §14b and decision 0016, "every variable is resolved once": each
    /// file's command ran once -- one file in its directory -- and every
    /// machine was read with the project's one value, which is one of what
    /// it made, and with the project's variable among its own; a machine it
    /// does not have is refused by its name, and its form in a message names
    /// its file and none of the values it filled.
    #[test]
    fn a_command_reads_its_project_once_whatever_it_asks_of_it() {
        for machines in [&["gw"][..], &["gw", "nas"], &["a", "b", "c", "d", "e"]] {
            let directory = tempfile::tempdir().expect("a directory");
            let at = directory.path();
            let file = counting(at, machines);
            let located = super::located(Some(&file))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            let project = located.project.as_ref().expect("every machine of it");
            // Nothing of a machine's is read before a machine is asked for.
            assert_eq!((ran(at, "project"), ran(at, machines[0])), (1, 0));
            crate::module::needs_met(&located.places)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
                .expect("nothing unmet");
            let output = atomos_output::Output::new(false);
            let mut stamps = std::collections::BTreeSet::new();
            for place in &located.places {
                let route = output.route("Read a machine");
                let reading = Reading::on(&route);
                let (_, read) = checked(place, &route, &reading)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
                // Read with: its description says the project's value.
                let description = read.config.description.as_ref().expect("described");
                stamps.extend(
                    description
                        .value
                        .split_whitespace()
                        .next()
                        .map(str::to_owned),
                );
                let said: Vec<&str> = read
                    .variables
                    .iter()
                    .map(|filled| filled.name.as_str())
                    .collect();
                assert_eq!(said, ["stamp", "own"], "{machines:?}");
            }
            assert_eq!(stamps.len(), 1, "one value in every machine: {stamps:?}");
            for machine in machines {
                project
                    .machine(machine)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            }
            let refused = project
                .machine("absent")
                .map(|_| ())
                .expect_err("no such machine");
            let said = atomos_error::said(refused.as_ref());
            assert!(said.contains("has no machine called \"absent\""), "{said}");
            let shown = format!("{project:?}");
            assert!(
                shown.contains("atomos.project.yaml") && !shown.contains("runs/project"),
                "{shown}"
            );
            assert_eq!(project.places().len(), machines.len());
            super::platform(project)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            assert_eq!(ran(at, "project"), 1, "{machines:?}");
            for machine in machines {
                assert_eq!(ran(at, machine), 1, "{machine} of {machines:?}");
            }
            let made: Vec<String> = std::fs::read_dir(at.join("runs/project"))
                .expect("its runs")
                .map(|made| {
                    format!(
                        "runs/project/{}",
                        made.expect("an entry").file_name().to_string_lossy()
                    )
                })
                .collect();
            assert_eq!(stamps.into_iter().collect::<Vec<_>>(), made, "{machines:?}");
        }
    }

    /// Verifies: REQ-BUILD-696. Technique: boundary -- the one file two
    /// machines are described in, a router pair's members. Oracle: §14b:
    /// its command ran once, and both members were read with its one value.
    #[test]
    fn a_router_pair_s_one_file_is_read_once_for_both_its_members() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
                 Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
                 range: 192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n    dhcp: \
                 192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: pair\n  - \
                 name: files\n    instances: one\nplane: files\n",
        )
        .expect("a project");
        std::fs::write(
            at.join("files.atomos.yaml"),
            "networks:\n  - network: lan\n",
        )
        .expect("a machine");
        let pair = at.join("gw.atomos.yaml");
        std::fs::write(
                &pair,
                "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
                 consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
            )
            .expect("the pair's");
        atomos_config::recommended::write(at).expect("their choices written");
        let mut text = std::fs::read_to_string(&pair).expect("the pair's");
        text.push_str(&counted(at, "own", "gw"));
        text.push_str("description: \"${own}\"\n");
        std::fs::write(&pair, text).expect("its variable");
        let project = super::resolution(&file)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let members: Vec<(&str, Option<&str>)> = project
            .machines()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
            .iter()
            .filter(|machine| machine.name.starts_with("gw"))
            .map(|machine| {
                (
                    machine.name.as_str(),
                    machine
                        .config
                        .description
                        .as_ref()
                        .map(|description| description.value.as_str()),
                )
            })
            .collect();
        assert_eq!(ran(at, "gw"), 1);
        assert_eq!(members.len(), 2, "{members:?}");
        assert_eq!(members[0].1, members[1].1, "{members:?}");
    }

    /// Verifies: REQ-BUILD-697. Technique: partition over why a machine's
    /// file does not read -- it is not there, this user may not read it, it
    /// is no file -- and over how its entry names it -- by its name, by a
    /// `file` of its own, by a router pair's name. Oracle: §6 and
    /// archreview-r54 R54-8 (d): the refusal's identifier, the project
    /// file's line that names it, the machine or the pair as the project
    /// knows it, the file, and a remedy.
    #[test]
    fn a_machine_s_file_that_does_not_read_is_refused_at_its_project_s_line() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: gw01\n    \
                 instances: one\n  - name: nas\n    instances: one\n    file: \
                 machines/nas.atomos.yaml\n  - name: edge\n    instances: pair\n",
        )
        .expect("a project");
        std::fs::create_dir(at.join("machines")).expect("made");
        let refused = |entry: &str| {
            let project = super::resolution(&file)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            let error = project.machines().map(<[_]>::len).expect_err("refused");
            let config = error
                .downcast_ref::<atomos_config::error::Error>()
                .unwrap_or_else(|| panic!("{}", atomos_error::said(error.as_ref())));
            assert_eq!(config.entry().id, "value-refused", "{entry}");
            config.to_string()
        };
        let display = |name: &str| at.join(name).display().to_string();
        let shown = file.display();
        // Not there, named by its name: at the entry's name.
        assert_eq!(
            refused("gw01"),
            format!(
                "{shown}:6:11: machines.name: the machine \"gw01\" is described in no file that \
                     reads\n  expected: {gw}, a file this user can read\n  found:    nothing at \
                     {gw}\n  write the machine's file there -- a machine joins its project with a \
                     line here and a file of its own -- or name the file it is described in with \
                     the entry's `file`",
                gw = display("gw01.atomos.yaml")
            )
        );
        // Not to be read by this user.
        std::fs::write(at.join("gw01.atomos.yaml"), "").expect("written");
        std::fs::set_permissions(
            at.join("gw01.atomos.yaml"),
            std::fs::Permissions::from_mode(0o000),
        )
        .expect("closed");
        let said = refused("gw01");
        std::fs::set_permissions(
            at.join("gw01.atomos.yaml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("opened");
        assert!(
            said.contains(&format!(
                "found:    {}, which this user may not read\n  give the user who runs atomos the \
                     right to read it",
                display("gw01.atomos.yaml")
            )),
            "{said}"
        );
        // No file, named by a `file` of its own: at its `file`.
        std::fs::create_dir(at.join("machines/nas.atomos.yaml")).expect("a directory");
        let said = refused("nas");
        assert!(
            said.starts_with(&format!(
                "{shown}:10:11: machines.file: the machine \"nas\" is described in no file that \
                     reads\n  expected: {}, a file this user can read\n  found:    {}, which did \
                     not read: ",
                display("machines/nas.atomos.yaml"),
                display("machines/nas.atomos.yaml")
            )) && said.ends_with(
                "\n  make the file readable where it is, or name another with the entry's `file`"
            ),
            "{said}"
        );
        // A router pair's one file, named by the pair's name: at its name.
        std::fs::remove_dir(at.join("machines/nas.atomos.yaml")).expect("removed");
        std::fs::write(at.join("machines/nas.atomos.yaml"), "").expect("written");
        let said = refused("edge");
        assert!(
            said.starts_with(&format!(
                "{shown}:11:11: machines.name: the router pair \"edge\" is described in no file \
                     that reads\n  expected: {edge}, a file this user can read\n  found:    nothing \
                     at {edge}\n",
                edge = display("edge.atomos.yaml")
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-696. Technique: state transition of a project's
    /// judgement of what its machines need of each other -- not met, met,
    /// asked again. Oracle: Q-464 and §14b: a judgement that is not met is
    /// made again by whoever asks next, and one that is met holds for the
    /// command, asked of nobody again.
    #[test]
    fn what_the_machines_need_is_judged_until_it_is_met_and_then_held() {
        let directory = tempfile::tempdir().expect("a directory");
        let project = super::resolution(&described(directory.path(), 2))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let mut judged = Vec::new();
        let mut asked = |answer: Result<(), &'static str>| {
            project
                .met(|machines| {
                    judged.push(machines.len());
                    Ok(answer)
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
        };
        assert_eq!(
            asked(Err("a need nobody meets")),
            Err("a need nobody meets")
        );
        assert_eq!(asked(Ok(())), Ok(()));
        assert_eq!(asked(Err("asked of nobody")), Ok(()));
        assert_eq!(judged, [2, 2]);
    }

    /// A project of `count` machines, `m0` to `m<count - 1>`, each
    /// described as itself, in `at`: its file.
    fn described(at: &Path, count: usize) -> PathBuf {
        let project = at.join("atomos.project.yaml");
        let entries = (0..count)
            .map(|machine| format!("  - name: m{machine}\n    instances: one\n"))
            .collect::<Vec<_>>()
            .concat();
        std::fs::write(
            &project,
            format!(
                "name: ordered\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n{entries}"
            ),
        )
        .expect("a project");
        for machine in 0..count {
            std::fs::write(
                at.join(format!("m{machine}.atomos.yaml")),
                format!("description: machine {machine}\n"),
            )
            .expect("a machine");
        }
        atomos_config::recommended::write(at).expect("their choices written");
        project
    }

    /// Every machine of the project whose file is `project`, as
    /// `atomos_config::project::assemble_every` assembles it from its files
    /// read here: each machine's configuration as it says itself.
    fn every_one_assembled(project: &Path) -> Vec<String> {
        let display = project.display().to_string();
        let empty = atomos_config::substitution::Scope {
            own: None,
            project: None,
        };
        let read = atomos_config::project::read_with(
            &display,
            &std::fs::read_to_string(project).expect("the project"),
            &empty,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let files = read
            .machines
            .iter()
            .map(|entry| {
                let file = project.with_file_name(entry.file()).display().to_string();
                let source = std::fs::read_to_string(&file).expect("the machine");
                let machine = atomos_config::project::image_with(&file, &source, &empty)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                (entry, file, machine)
            })
            .collect();
        atomos_config::project::assemble_every(&read, &display, files)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into_iter()
            .map(|(_, _, config)| format!("{config:?}"))
            .collect()
    }

    proptest::proptest! {
        // Each case writes and reads a project of up to six machines twice;
        // 32 of them reach every order of three and many of six.
        #![proptest_config(atomos_testkit::properties::with_cases(32))]

        /// Verifies: REQ-BUILD-696. Technique: metamorphic property over
        /// generated projects of one to six machines and every order of
        /// asking for them by name. Oracle: assembly's own specification --
        /// each machine as `assemble_every` gives it for the same files --
        /// and the order the machines are asked in changes none of them.
        #[test]
        fn a_machine_asked_for_is_the_one_its_project_assembles_in_whatever_order(
            (count, order) in (1usize..=6).prop_flat_map(|count| {
                (
                    proptest::strategy::Just(count),
                    proptest::strategy::Just((0..count).collect::<Vec<_>>()).prop_shuffle(),
                )
            })
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let file = described(directory.path(), count);
            let expected = every_one_assembled(&file);
            let project = super::resolution(&file)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            for &machine in &order {
                let asked = project
                    .machine(&format!("m{machine}"))
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
                proptest::prop_assert_eq!(&format!("{:?}", asked.config), &expected[machine]);
            }
        }
    }
}
