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

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::inputs;
use atomos_config::warnings::{Said, Warning};
use atomos_cryptography::policy::keys::KeyKind;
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
    /// What is said of the machine's SSH host certificate, and of the
    /// project's CA root it trusts, where either ends soon, once it is bound
    /// (`crate::ssh_hosts::bound`, [`trusting`]).
    pub(crate) lagging: Vec<atomos_config::warnings::Warning>,
    /// Every variable the reading filled, of every file it read -- the
    /// machine's, the project's and its other machines' -- each with the
    /// file that declares it, as the record of a build writes them
    /// ([`atomos_engine::variables::written`]).
    pub(crate) recorded: Vec<atomos_engine::manifest::Variable>,
    /// The project as the reading resolved it, for a machine of one: what
    /// a build judges what the project's machines need of each other by,
    /// so that the check and the image are of one reading (§14b).
    pub(crate) resolution: Option<Box<Resolution>>,
}

/// What the secrets a configuration names come to.
pub(crate) enum Secrets {
    /// It names none.
    None,
    /// It names some, and every one is in the vault beside it -- but those
    /// the project derives and the vault lacks yet, which the build makes.
    Held { names: usize, unmade: Vec<String> },
    /// It names some, and there is no vault beside it to check them against.
    NoVault { names: usize, vault: PathBuf },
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
    /// A machine of the project whose file `project` is.
    Machine {
        /// The project's file.
        project: PathBuf,
        /// The machine's name, its entry's.
        name: String,
        /// The machine's own file.
        file: PathBuf,
    },
}

impl Place {
    /// What is kept beside: the configuration's file, or the project's --
    /// its vault, its keys.
    pub(crate) fn home(&self) -> &Path {
        match self {
            Self::File(file) => file,
            Self::Machine { project, .. } => project,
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
            Self::Machine { project, .. } => Some(project),
        }
    }

    /// Where the material a build makes is kept: beside the configuration,
    /// or beside the project in a directory of the machine's own -- two
    /// machines of one project are two identities.
    pub(crate) fn keys(&self) -> PathBuf {
        match self {
            Self::File(file) => crate::material::beside(file),
            Self::Machine { project, name, .. } => crate::material::beside(project).join(name),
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
    /// -- the project's CA root, which every machine's devices trust: beside
    /// the configuration, or beside the project, above its machines' own.
    pub(crate) fn shared_keys(&self) -> PathBuf {
        match self {
            Self::File(file) => crate::material::beside(file),
            Self::Machine { project, .. } => crate::material::beside(project),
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
    /// The machines the command is about.
    pub(crate) places: Vec<Place>,
    /// What is to be said of the project's administrators' keys and of its
    /// recovery key, at the command's end ([`remind`]).
    pub(crate) reminders: Vec<Warning>,
    /// The project's acknowledgements, where the places are every machine of
    /// it, and none where they are a part: what none of the machines raises
    /// can be said of all of them alone.
    pub(crate) acknowledged: Acknowledged,
    /// The project's file read, where the places are every machine of it:
    /// what its workloads and their entries derive is said of the project,
    /// not of a machine, once its machines' files are read ([`platform`]).
    pub(crate) project: Option<ProjectRead>,
}

/// A project's file, read with its variables filled: what [`platform`]
/// reads its machines' files beside, and only it.
pub(crate) struct ProjectRead {
    /// The file.
    file: PathBuf,
    /// The file, as the command names it.
    display: String,
    /// What it says.
    read: atomos_config::project::Project,
    /// Its variables, filled.
    variables: atomos_engine::variables::Resolved,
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
    /// Every machine of the project `file`, shown as `display`, read as
    /// `read` with its `variables` filled: with its acknowledgements and the
    /// project.
    fn every(
        places: Vec<Place>,
        reminders: Vec<Warning>,
        file: PathBuf,
        display: String,
        read: atomos_config::project::Project,
        variables: atomos_engine::variables::Resolved,
    ) -> Self {
        let project = ProjectRead {
            file,
            display,
            read,
            variables,
        };
        Self {
            places,
            reminders,
            acknowledged: Acknowledged {
                file: project.display.clone(),
                acknowledge: project.read.acknowledge.clone(),
            },
            project: Some(project),
        }
    }

    /// A file that is no project's machine: an image, or atomos's own.
    fn alone(place: Place) -> Self {
        Self {
            places: vec![place],
            reminders: Vec::new(),
            acknowledged: Acknowledged::default(),
            project: None,
        }
    }
}

/// The project file in `directory`, where there is one.
fn project_in(directory: &Path) -> Option<PathBuf> {
    let file = directory.join(atomos_config::project::FILE);
    file.is_file().then_some(file)
}

/// The project a command's scope names (`-p`, CLI-022): the file in the
/// directory named, the project's file named itself, or -- where nothing
/// is named -- the one in the working directory; or what is named, where
/// it is neither a directory nor a project's file, for the command to read
/// as its own (a machine's file, an image) or refuse. The one resolver of
/// a project named as scope, which every command that takes one reads it
/// by.
///
/// # Errors
///
/// A directory named, or the working directory, that holds no project.
pub(crate) fn scoped(named: Option<&Path>) -> Result<Result<PathBuf, &Path>, Error> {
    match named {
        Some(named) if named.is_dir() => match project_in(named) {
            Some(project) => Ok(Ok(project)),
            None => anyhow::bail!(
                "{} holds no {}: a project is a directory with one; `atomos init` makes one",
                named.display(),
                atomos_config::project::FILE
            ),
        },
        Some(named) if named.file_name() == Some(atomos_config::project::FILE.as_ref()) => {
            Ok(Ok(named.to_owned()))
        }
        Some(named) => Ok(Err(named)),
        None => match project_in(Path::new(".")) {
            Some(project) => Ok(Ok(project)),
            None => anyhow::bail!(no_project_here()),
        },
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
        Given::Project(project, only) => of_the_project(&project, only),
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
    of_the_project(&project, only)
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
    let (project, only) = match scoped(named)? {
        Ok(project) => (project, Only::Every),
        // An image built already -- a file, or a device that holds one -- is
        // booted as it is, whatever is beside it.
        Err(named) if named.exists() && !configuration(named)? => {
            return Ok(Given::Alone(Place::File(named.to_owned())));
        }
        // A machine's file is read as the project beside it reads it: alone,
        // it has neither a name nor the networks it is on.
        Err(named) if named.exists() || named.components().count() > 1 => {
            match (
                project_in(crate::program::directory_of(named)),
                named.file_name().and_then(|file| file.to_str()),
            ) {
                (Some(project), Some(file)) => (project, Only::DescribedIn(file.to_owned())),
                _ => return Err(alone(named)),
            }
        }
        Err(machine) => match (project_in(Path::new(".")), machine.to_str()) {
            (Some(project), Some(name)) => (project, Only::Called(name.to_owned())),
            _ => anyhow::bail!(
                "{} is neither a file nor a machine of a project here: the working directory \
                 holds no {}; `atomos init` makes one",
                machine.display(),
                atomos_config::project::FILE
            ),
        },
    };
    Ok(Given::Project(project, only))
}

/// [`located`], of the project whose file is `project` and its machines
/// `only` names.
fn of_the_project(project: &Path, only: Only) -> Result<Located, Error> {
    let display = project.display().to_string();
    let source = hand_written(project)?;
    let (read, variables) = project_read(project, &display, &source)?;
    let reminders = reminded(&display, &read)?;
    let directory = crate::program::directory_of(project);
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
        .map(|entry| Place::Machine {
            project: project.to_owned(),
            name: entry.name.value.to_string(),
            file: directory.join(entry.file()),
        })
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
        Only::Every => Ok(Located::every(
            machines,
            reminders,
            project.to_owned(),
            display,
            read,
            variables,
        )),
        Only::Called(_) | Only::DescribedIn(_) => Ok(Located {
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

/// Why a file named with no project beside it, which is no image -- those
/// are booted as they are -- is not read: a configuration is refused, as
/// every machine is one of a project (Q-271); what is not there cannot be
/// read.
fn alone(named: &Path) -> Error {
    match configuration(named) {
        Err(unread) => unread,
        Ok(_) => anyhow::anyhow!(
            "{} has no {} beside it, and a configuration is always a machine of a project \
             (Q-271): `atomos init` there makes the project, and the file its machine's -- \
             its `name` the machine's entry",
            named.display(),
            atomos_config::project::FILE
        ),
    }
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

/// One machine of a project, assembled, as [`every_machine`] assembles it.
/// With every entry of the vault any machine of the project refers to.
pub(crate) fn assembled(
    project: &Path,
    name: &str,
) -> Result<(atomos_config::schema::Config, BTreeSet<String>), Error> {
    let (machine, referred) = resolution(project)?.machine(name)?;
    Ok((machine.config, referred))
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
///
/// # Errors
///
/// The project's file does not read.
pub(crate) fn project_cache(
    place: &Place,
) -> Result<Option<(atomos_cache::roots::Project, Option<u64>)>, Error> {
    let Place::Machine { project, .. } = place else {
        return Ok(None);
    };
    let display = project.display().to_string();
    let source = hand_written(project)?;
    let (read, _) = project_read(project, &display, &source)?;
    let size = read
        .cache
        .as_ref()
        .and_then(atomos_config::schema::cache::Cache::size_bytes);
    Ok(Some((
        atomos_cache::roots::Project {
            file: project_named(project),
            name: read.name.value,
        },
        size,
    )))
}

/// Every machine of a project, by its name, assembled: the project read,
/// every machine's file read -- one provider of each network is a fact about
/// all of them -- and each put together with what of the project it is on.
pub(crate) fn every_machine(
    project: &Path,
) -> Result<Vec<(String, atomos_config::schema::Config)>, Error> {
    resolution(project)?.every()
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

/// A project with every file of it read and every variable of them
/// resolved (§14b): what any of its machines is assembled from.
pub(crate) struct Resolution {
    /// The project's file, as the commands name it.
    display: String,
    /// The project.
    project: atomos_config::project::Project,
    /// The project's variables, filled.
    variables: atomos_engine::variables::Resolved,
    /// Each machine's file once, in the order the project's entries first
    /// name it: the two members of a router pair are of one file.
    files: Vec<Written>,
    /// For each of the project's entries, in their order, its file: an
    /// index into `files`.
    machines: Vec<usize>,
}

/// A machine's file, read, its variables resolved.
struct Written {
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

/// What a command's reading step gathers of the place it reads.
enum Gathered<'p> {
    /// A file of its own, as it is written, its own variables resolved.
    Alone(String, atomos_engine::variables::Resolved),
    /// A machine of a project: the project resolved, and the machine's name.
    Machine(Box<Resolution>, &'p str),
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

/// The project whose file is `project` and every machine's file of it,
/// each file's variables resolved once.
///
/// # Errors
///
/// A file does not read, or a variable cannot be filled.
pub(crate) fn resolution(project: &Path) -> Result<Resolution, Error> {
    let display = project.display().to_string();
    let source = hand_written(project)?;
    let (read, variables) = project_read(project, &display, &source)?;
    Resolution::of(project, display, read, variables)
}

impl Resolution {
    /// The project's file, read with its variables filled.
    pub(crate) fn project(&self) -> &atomos_config::project::Project {
        &self.project
    }

    /// The project whose file is `file`, shown as `display`, read as `read`
    /// with its `variables` filled, and every machine's file of it, each
    /// file's own variables resolved.
    ///
    /// # Errors
    ///
    /// A machine's file does not read, or a variable of it cannot be filled.
    fn of(
        project: &Path,
        display: String,
        read: atomos_config::project::Project,
        variables: atomos_engine::variables::Resolved,
    ) -> Result<Self, Error> {
        let directory = crate::program::directory_of(project);
        let mut files: Vec<Written> = Vec::with_capacity(read.machines.len());
        let mut machines = Vec::with_capacity(read.machines.len());
        for entry in &read.machines {
            let named = entry.file();
            // A file is read and its variables filled once, however many
            // machines it describes: a pair's members are of one file, and
            // its commands answer once for both.
            if let Some(index) = files.iter().position(|written| written.file == named) {
                machines.push(index);
                continue;
            }
            let file = directory.join(&named);
            let display = file.display().to_string();
            let source = hand_written(&file)?;
            // A file's variables are read and run beside that file, as a lone
            // file's are: a machine's file may lie below the project's.
            let variables = resolved(&file, &display, &source, Some((project, &named)))?;
            machines.push(files.len());
            files.push(Written {
                file: named,
                display,
                source,
                variables,
            });
        }
        Ok(Self {
            display,
            project: read,
            variables,
            files,
            machines,
        })
    }

    /// Every machine, assembled: each machine's file read with its own
    /// variables and its project's put in, and every one put together with
    /// what of the project it is on -- every one, though one is asked for:
    /// what a machine is told of the others is part of it.
    ///
    /// # Errors
    ///
    /// A machine's file is refused, or the project's machines together are.
    pub(crate) fn assembled(&self) -> Result<Vec<Machine>, Error> {
        let read = self.image_files()?;
        let used: Vec<_> = read
            .iter()
            .map(|(_, _, machine)| machine.used.clone())
            .collect();
        let assembled = atomos_config::project::assemble_every(&self.project, &self.display, read)?;
        // A machine's inputs are the project's variables its configuration
        // holds -- those the project's file uses, and those its own file
        // does -- and its own: one only another machine uses is none of its.
        Ok(assembled
            .into_iter()
            .zip(self.written())
            .zip(used)
            .map(|(((entry, _, config), written), used)| Machine {
                name: entry.name.value.to_string(),
                config,
                variables: self
                    .variables
                    .how
                    .iter()
                    .filter(|filled| {
                        self.project.used.contains(&filled.name) || used.contains(&filled.name)
                    })
                    .chain(&written.variables.how)
                    .cloned()
                    .collect(),
            })
            .collect())
    }

    /// Every machine, assembled as [`Resolution::assembled`] assembles it,
    /// by its name.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`].
    pub(crate) fn every(&self) -> Result<Vec<(String, atomos_config::schema::Config)>, Error> {
        Ok(self
            .assembled()?
            .into_iter()
            .map(|machine| (machine.name, machine.config))
            .collect())
    }

    /// Each machine's file, in the order of the project's entries: a pair's
    /// one file once for each of its members.
    fn written(&self) -> impl Iterator<Item = &Written> {
        self.machines.iter().map(|&index| &self.files[index])
    }

    /// Every variable of every file of the project -- its own and every
    /// machine's, whichever machine is built: each is filled to assemble
    /// any one -- once, as the record of a build writes them, each with the
    /// file that declares it as the project names it ([`Taken::of`]).
    fn recorded(&self) -> Vec<atomos_engine::manifest::Variable> {
        let project =
            self.variables.how.iter().map(|filled| {
                atomos_engine::variables::written(atomos_config::project::FILE, filled)
            });
        let machines = self.files.iter().flat_map(|written| {
            written
                .variables
                .how
                .iter()
                .map(|filled| atomos_engine::variables::written(&written.file, filled))
        });
        project.chain(machines).collect()
    }

    /// Every machine's file of the project, each read with its own variables
    /// and its project's put in: each machine's entry, its file as it is
    /// said, and the file read.
    ///
    /// # Errors
    ///
    /// An image file is refused.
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
        let mut read = Vec::with_capacity(self.machines.len());
        let mut refused = Vec::new();
        for (entry, written) in self.project.machines.iter().zip(self.written()) {
            let scope = atomos_config::substitution::Scope {
                own: Some(&written.variables.values),
                project: Some(atomos_config::substitution::Inherited {
                    file: &self.display,
                    declared: &self.project.variables,
                    values: &self.variables.values,
                }),
            };
            // Every file's refusals, each file read whatever another's says:
            // what a person mends in one pass (D-20261225-0413-6).
            match atomos_config::project::image_with(&written.display, &written.source, &scope) {
                Ok(machine) => read.push((entry, written.display.clone(), machine)),
                Err(error) => refused.push(error),
            }
        }
        if let Some(refused) = atomos_config::error::Error::every(refused) {
            return Err(refused.into());
        }
        Ok(read)
    }

    /// The machine called `name`, assembled as [`Resolution::assembled`]
    /// assembles every one, with every entry of the vault any machine of
    /// the project refers to.
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`], and the project has no machine called
    /// so, or it is a member of a router pair whose addresses nothing holds
    /// yet.
    pub(crate) fn machine(&self, name: &str) -> Result<(Machine, BTreeSet<String>), Error> {
        let assembled = self.assembled()?;
        let referred = assembled
            .iter()
            .flat_map(|machine| machine.config.references())
            .map(|reference| reference.entry.into_owned())
            .collect();
        let machine = assembled
            .into_iter()
            .find(|machine| machine.name == name)
            .with_context(|| format!("{} has no machine called {name:?}", self.display))?;
        // A member of a router pair waits for what holds the pair's addresses.
        atomos_config::project::awaiting_vrrp(&self.display, &machine.config)?;
        Ok((machine, referred))
    }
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
pub(crate) fn platform(project: ProjectRead) -> Result<Platform, Error> {
    let file = project.file.clone();
    let project = Resolution::of(
        &project.file,
        project.display,
        project.read,
        project.variables,
    )?;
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
    let base = file.parent().unwrap_or_else(|| Path::new("."));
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
/// refers to. Read without a passphrase: the names are in the clear. What
/// the build keeps there of its own -- a machine's vault and its passphrase
/// -- is in the vault's compartments, which are no entries.
fn unused(vault: &Path, referred: &BTreeSet<String>) -> Result<Vec<String>, Error> {
    if !vault.exists() {
        return Ok(Vec::new());
    }
    Ok(crate::vault::names(vault)?
        .into_iter()
        .filter(|name| !referred.contains(name))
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
        Place::Machine { project, name, .. } => {
            resolution(project).map(|resolution| Gathered::Machine(Box::new(resolution), name))
        }
    })?;

    // Three parts, in order: syntax and coherence, then the inputs. The last is
    // the only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let (config, referred, variables) = route.run(reading.check, || {
        let (config, referred, variables) = match &read {
            Gathered::Machine(resolution, name) => {
                let (machine, referred) = resolution.machine(name)?;
                (machine.config, Some(referred), machine.variables)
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
        let secrets = secrets(&display, &config, place.home())?;
        let unused = match &referred {
            Some(referred) => unused(&crate::vault::beside(place.home()), referred)?,
            None => Vec::new(),
        };
        Ok::<_, anyhow::Error>((secrets, unused))
    })?;
    // What the record of a build of it names: every variable filled, of
    // every file read -- a file of no project's by its own name.
    let (recorded, resolution) = match read {
        Gathered::Machine(resolution, _) => (resolution.recorded(), Some(resolution)),
        Gathered::Alone(_, variables) => {
            let file = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            let recorded = variables
                .how
                .iter()
                .map(|filled| atomos_engine::variables::written(&file, filled))
                .collect();
            (recorded, None)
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
            resolution,
        },
    ))
}

/// What a configuration claims: the claims its image carries, and its
/// protection matrix read off them (Q-494).
pub(crate) struct Claimed {
    /// The claims it derives.
    pub(crate) claims: Vec<atomos_config::expectations::Expectation>,
    /// Its protection matrix, per network and flow class.
    pub(crate) protection: atomos_config::protection::matrix::Matrix,
}

/// What the configuration claims, derived once, by a command that has bound
/// it as it binds it -- the root it trusts, the machine's host certificate,
/// the sockets of its settings, a VLAN one carries untagged, each of which
/// changes what the image claims (Q-052, decision 0268) -- or, by one that
/// binds nothing, as it is read.
///
/// # Errors
///
/// A cell a class of flow requires that nothing accounts for: atomos's own
/// fault, refused (Q-494).
pub(crate) fn derived(
    display: &str,
    config: &atomos_config::schema::Config,
) -> Result<Claimed, Error> {
    let claims = atomos_config::expectations::derive(config);
    let protection = read_off(display, config, &claims)?;
    Ok(Claimed { claims, protection })
}

/// The protection matrix of `config`, read off its `claims`.
///
/// # Errors
///
/// A cell a class of flow requires that nothing accounts for, said of the
/// configuration's file.
fn read_off(
    display: &str,
    config: &atomos_config::schema::Config,
    claims: &[atomos_config::expectations::Expectation],
) -> Result<atomos_config::protection::matrix::Matrix, Error> {
    atomos_config::protection::matrix::of(config, claims).map_err(|contradiction| {
        anyhow::anyhow!("{display}: {}", atomos_error::said(&contradiction))
    })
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
    path: &Path,
) -> Result<Secrets, Error> {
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
        return Ok(Secrets::NoVault { names, vault });
    }

    let held = crate::vault::names(&vault)?;
    // A WireGuard key is made, not typed; and so is the project's CA root,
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
    pub(crate) fn told(&self, claimed: &Claimed, summary: &mut Summary) {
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
            Secrets::NoVault { names, vault } => {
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
    pub(crate) fn noted(&self, path: &Path, output: &Output) {
        if let Secrets::NoVault { .. } = &self.secrets {
            output.finding(
                &atomos_config::warnings::NO_VAULT_TO_CHECK_AGAINST,
                &format!(
                    "the secrets' names would be checked against a vault without a passphrase; \
                     `atomos vault init {}` makes one",
                    path.display()
                ),
            );
        }
    }
}

/// The project's CA root a machine of a project is to trust, bound from the
/// first of `keys` that holds it -- the directory `--keys` names, then the
/// project's keys beside it, where the build that makes it writes it. In none, the
/// image trusts nothing of the instance's, and the configuration's warnings
/// say so (`instance-root-not-made`). What is said of the root where it ends
/// soon (`atomos_config::risk::ending_root`, Q-485).
///
/// # Errors
///
/// A file there that cannot be read, or is not one certificate.
pub(crate) fn trusting(
    config: &mut atomos_config::schema::Config,
    keys: &[&Path],
) -> Result<Vec<atomos_config::warnings::Warning>, Error> {
    let Some(trust) = config.trust.as_mut() else {
        return Ok(Vec::new());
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
        return Ok(Vec::new());
    };
    let not_one = || {
        format!(
            "{} is not the one certificate the build writes of the project's CA root: `atomos \
             key rotate ca-root` makes the root anew and writes it there",
            file.display()
        )
    };
    let blocks = root.matches("-----BEGIN CERTIFICATE-----").count();
    anyhow::ensure!(
        blocks == 1 && root.trim_end().ends_with("-----END CERTIFICATE-----"),
        not_one()
    );
    let ends = atomos_cryptography::certificate::Certificate::read_pem(root.as_bytes())
        .and_then(|certificate| certificate.not_after())
        .with_context(not_one)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    trust.root = Some(root);
    Ok(atomos_config::risk::ending_root(ends, now)
        .into_iter()
        .collect())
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
            let made = atomos_engine::material::WireGuardPair::made(
                atomos_cryptography::policy::keys::KeyKind::WireGuardLink,
            )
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
            KeyKind::BackupPull,
            absent,
        )?);
        hub.host_key = Some(public_half(
            display,
            keys,
            &backup::host_entry(&hub.name),
            KeyKind::BackupHost,
            absent,
        )?);
        backed.signer = Some(public_half(
            display,
            keys,
            &backup::signer_entry(&config.name.value),
            KeyKind::BackupSigner,
            absent,
        )?);
    }
    if let Some(holding) = backed.holding.as_mut() {
        for source in &mut holding.sources {
            source.host_key = Some(public_half(
                display,
                keys,
                &backup::host_entry(&source.name),
                KeyKind::BackupHost,
                absent,
            )?);
            source.key = Some(public_half(
                display,
                keys,
                &backup::restore_entry(&source.name),
                KeyKind::BackupRestore,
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

/// The public half of the backup's key `entry`, of the register's `kind`,
/// as `authorized_keys` and `known_hosts` take it: its type and key,
/// without the comment.
fn public_half(
    display: &str,
    keys: &[&Path],
    entry: &str,
    kind: KeyKind,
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
        let made = atomos_engine::material::made(kind, "made for the run")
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
    finished_beside(path)?;
    let display = path.display();
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {display}"))?;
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
/// finished from its journal (`atomos_config::edit::recovered`, decision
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
    let recovered = atomos_config::edit::recovered(directory)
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

    use super::{
        Absent, Place, READ, Reading, assembled, backing_up, checked, hand_written, linking,
        named_by_its_file, places, project_cache, project_read, read_off, restoring, warned,
    };

    #[test]
    fn a_matrix_a_cell_of_lacks_its_claim_is_refused_of_the_configuration_s_file() {
        // Technique: error guessing -- the one claim of a router's C1
        // firewall cell taken away. Oracle: Q-494, a required cell nothing
        // accounts for is atomos's own fault, refused naming the file and
        // the cell; with the claim, the matrix reads.
        let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                       Europe/Berlin\n    people: 4\nnetworks:\n  - name: lan\n    range: \
                       10.0.1.0/24\n    vlan: 11\nmachines:\n  - name: gw\n    instances: one\n";
        let router = "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
                      passphrase\n";
        let config = atomos_config::recommended::machine(project, "gw", router).expect("it reads");
        let claims = atomos_config::expectations::derive(&config);
        assert!(read_off("gw.atomos.yaml", &config, &claims).is_ok());
        let lacking: Vec<_> = claims
            .into_iter()
            .filter(|claim| claim.id != "networks:peers_counted/lan")
            .collect();
        let refused = read_off("gw.atomos.yaml", &config, &lacking).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with("gw.atomos.yaml: the protection matrix's cell C1 lan")
                && said.contains("networks:peers_counted/lan"),
            "{said}"
        );
    }

    /// The journal of one write, `id`, under `key`, in `directory`: the
    /// project's file there given `after` where it holds `before`, its new
    /// text written beside it.
    fn journal_of(
        key: &atomos_config::edit::JournalKey,
        (directory, id): (&Path, &str),
        (before, after): (&str, &str),
    ) {
        let project = directory.join("atomos.project.yaml");
        let staged = format!(".atomos-edit.{id}.joined.atomos.project.yaml");
        std::fs::write(directory.join(&staged), after).expect("written");
        let digest = |text: &str| hex::encode(atomos_cryptography::digest::sha256(text.as_bytes()));
        let text = format!(
            "atomos-edit-journal\n{} {} {} {}\n",
            hex::encode(project.as_os_str().as_encoded_bytes()),
            hex::encode(&staged),
            digest(before),
            digest(after),
        );
        let journal = atomos_config::edit::Journal::read(Path::new("journal"), text.as_bytes())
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
        let key = atomos_config::edit::Keyring::of_user()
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
        let planted = atomos_config::edit::JournalKey::generated().expect("another key");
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
        assert_eq!(project_cache(&place).expect("no project to read"), None);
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
        let assembled = super::resolution(&at.join("atomos.project.yaml"))
            .and_then(|resolution| resolution.assembled())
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
        (value, sha256): (serde_json::Value, Option<String>),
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
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
            .recorded();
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
                    (serde_json::json!("one"), None)
                ),
                recorded_as(
                    "machines/b.atomos.yaml",
                    "version",
                    "the file VERSION",
                    (
                        serde_json::Value::Null,
                        Some(hex::encode(atomos_cryptography::digest::sha256(b"b's own")))
                    )
                ),
                recorded_as(
                    "gw.atomos.yaml",
                    "serial",
                    &format!("/usr/bin/mktemp -p {}", runs.display()),
                    (serde_json::json!(ran[0]), None)
                ),
            ]
        );
    }

    /// Verifies: REQ-BUILD-708. Technique: fault injection -- a reading
    /// that dropped what it resolved would leave the build's check of what
    /// the machines need of each other (Q-464) nothing to judge, and the
    /// check meets everything without one. Oracle: §14b and Q-464 -- the
    /// machine of a project, read as a build reads it, keeps the one
    /// resolution of every file of its project, and it names every machine
    /// of it, the one read and the other.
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
        let place = Place::Machine {
            project,
            name: "a".to_owned(),
            file: at.join("a.atomos.yaml"),
        };
        let route = atomos_output::Output::new(false).route("Read a machine of a project");
        let reading = Reading::on(&route);
        let (_, read) = checked(&place, &route, &reading)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let resolution = read.resolution.expect("the project's resolution kept");
        let machines: Vec<String> = resolution
            .every()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())))
            .into_iter()
            .map(|(name, _)| name)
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
            (serde_json::json!("one"), None),
        );
        let version = recorded_as(
            "machines/b.atomos.yaml",
            "version",
            "the file VERSION",
            (serde_json::Value::Null, Some("0a".repeat(32))),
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
        let machine = |project: PathBuf| Place::Machine {
            project,
            name: "gw".to_owned(),
            file: PathBuf::from("gw.atomos.yaml"),
        };
        // Its file through a link, and its name as the file says it.
        assert_eq!(
            project_cache(&machine(real.join("linked/atomos.project.yaml"))).expect("read"),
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
        assert!(project_cache(&machine(gone)).is_err());
        // And a path that is none stays as it is.
        assert_eq!(super::project_named(Path::new("")), PathBuf::new());
    }

    #[test]
    fn each_finding_is_said_once_by_its_entry_or_as_acknowledged() {
        // Every finding a command raised is said, by its entry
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
        // Two machines of one project are two identities; the project's CA
        // root is the whole instance's, above them.
        let machine = Place::Machine {
            project: PathBuf::from("office/atomos.project.yaml"),
            name: "gw01".to_owned(),
            file: PathBuf::from("office/gw01.atomos.yaml"),
        };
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
                    (serde_json::json!("east"), None)
                ),
                recorded_as(
                    "kiosk.atomos.yaml",
                    "seat",
                    "the file SEAT",
                    (
                        serde_json::Value::Null,
                        Some(hex::encode(atomos_cryptography::digest::sha256(b"front")))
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
        // A device that holds no configuration is an image as well, beside a
        // project or not: the null device's nothing is no text.
        let device = at.join("disk");
        std::os::unix::fs::symlink("/dev/null", &device).expect("linked");
        let booted = places(Some(&device)).expect("a device beside a project");
        assert!(matches!(booted.as_slice(), [Place::File(file)] if *file == device));
        // A file of no project that is not there is said unread.
        let gone = at.join("elsewhere").join("gone.img");
        let unread = places(Some(&gone)).map_err(|error| atomos_error::said(error.as_ref()));
        assert!(
            unread
                .as_ref()
                .is_err_and(|error| error.starts_with(&format!("cannot read {}", gone.display()))),
            "{unread:?}"
        );
    }

    /// A directory named is a project only where it holds the
    /// project's file (Q-223). Technique: boundary -- a directory with
    /// nothing in it. Oracle: the refusal names the directory and the file
    /// it lacks, and the command that makes one.
    #[test]
    fn a_directory_without_a_project_file_is_no_project() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-no-project-")
            .tempdir()
            .expect("a directory of the test's own");
        let refused = places(Some(temporary.path()))
            .map_err(|error| atomos_error::said(error.as_ref()))
            .expect_err("no project");
        assert_eq!(
            refused,
            format!(
                "{} holds no atomos.project.yaml: a project is a directory with one; `atomos \
                 init` makes one",
                temporary.path().display()
            )
        );
    }

    /// A machine is named by its project's entry (Q-223), and
    /// atomos's own file is read alone, as a project of nothing else.
    /// Technique: partition -- a name the project has no entry for; a file
    /// alone that does not read. Oracle: the refusal names the project and
    /// the name; the schema's refusal of a field it does not know.
    #[test]
    fn a_machine_the_project_does_not_name_and_a_file_alone_that_does_not_read_are_refused() {
        let (_directory, project) = linked_project("unnamed");
        let unnamed = assembled(&project, "gw-munich")
            .map(|_| ())
            .map_err(|error| atomos_error::said(error.as_ref()))
            .expect_err("no such machine");
        assert_eq!(
            unnamed,
            format!("{} has no machine called \"gw-munich\"", project.display())
        );

        let temporary = tempfile::Builder::new()
            .prefix("atomos-own-file-unread-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("prober.atomos.yaml");
        std::fs::write(&file, "target: vm\nunknown: 1\n").expect("a configuration");
        let route = atomos_output::Output::new(false).route("Read atomos's own file");
        let reading = Reading::on(&route);
        let refused = checked(&Place::File(file), &route, &reading)
            .map(|_| ())
            .expect_err("a field the schema does not know");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("unknown field `unknown`"), "{said}");
    }

    /// The project's CA root a machine trusts is the one
    /// certificate the build wrote, read from the first keys directory that
    /// holds it (`trusting`). Technique: partition of what is at the file --
    /// something that cannot be read as text, text that is no certificate,
    /// one certificate -- and of the directories, the first without it.
    /// Oracle: the refusals name the file; the root bound is the file's text.
    #[test]
    fn the_root_a_machine_trusts_is_the_one_certificate_beside_it_or_refused() {
        let (directory, project) = linked_project("trusting");
        let (mut config, _) = assembled(&project, "gw-berlin").expect("assembled");
        config.trust = Some(atomos_config::project::Trust {
            for_clocks: Vec::new(),
            for_telemetry: true,
            entered: atomos_config::error::Location { line: 1, column: 1 },
            root: None,
        });
        let (empty, keys) = (
            directory.path().join("empty"),
            directory.path().join("keys"),
        );
        std::fs::create_dir_all(&empty).expect("a directory without the root");
        let file = keys.join("ca-root.crt");
        std::fs::create_dir_all(&file).expect("a directory where the root goes");
        let said = |config: &mut atomos_config::schema::Config| {
            atomos_error::said(
                super::trusting(config, &[&empty, &keys])
                    .expect_err("refused")
                    .as_ref(),
            )
        };
        let unread = said(&mut config);
        assert!(
            unread.starts_with(&format!("reading {}: ", file.display())),
            "{unread}"
        );
        std::fs::remove_dir(&file).expect("removed");
        std::fs::write(&file, "no certificate\n").expect("written");
        assert_eq!(
            said(&mut config),
            format!(
                "{} is not the one certificate the build writes of the project's CA root: \
                 `atomos key rotate ca-root` makes the root anew and writes it there",
                file.display()
            )
        );
        // One block, which OpenSSL reads as no certificate: refused the same,
        // OpenSSL's word under it.
        std::fs::write(
            &file,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("written");
        let unread = said(&mut config);
        assert!(
            unread.starts_with(&format!(
                "{} is not the one certificate the build writes of the project's CA root: \
                 `atomos key rotate ca-root` makes the root anew and writes it there: ",
                file.display()
            )),
            "{unread}"
        );
        let root = atomos_pki::authority::Root::made(
            "office",
            "office.example.com",
            std::time::SystemTime::now(),
        )
        .expect("a root")
        .certificate()
        .expect("its certificate");
        std::fs::write(&file, &root).expect("written");
        // A root made now ends in ten years: nothing said of its end.
        assert_eq!(
            super::trusting(&mut config, &[&empty, &keys]).expect("one certificate"),
            []
        );
        assert_eq!(
            config
                .trust
                .as_ref()
                .and_then(|trust| trust.root.as_deref()),
            Some(root.as_str())
        );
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
            let (mut config, _) = assembled(&project, "gw-berlin").expect("assembled");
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
            let (mut config, _) = assembled(&project, "gw-berlin").expect("assembled");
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
            let (mut config, _) = assembled(&project, name).expect("assembled");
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
            let (mut config, _) = assembled(&project, name).expect("assembled");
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
        let (mut config, _) = assembled(&project, "files").expect("assembled");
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
        let (mut config, _) = assembled(&project, "files").expect("assembled");
        config.backup = None;
        backing_up("files", &mut config, &[&keys], Absent::Refused).expect("nothing to read");
        // And a place that cannot be read is said, not passed over.
        std::fs::remove_file(keys.join("backup-pull-keeper.pub")).expect("removed");
        std::fs::create_dir(keys.join("backup-pull-keeper.pub")).expect("a folder");
        let said = format!("{:#}", backed("files").expect_err("unread"));
        assert!(said.starts_with("reading "), "{said}");
    }

    /// Verifies: CLI-022. Technique: partition of what a scope names -- a
    /// project's directory, a directory with none, the project's file, a
    /// machine's file. Oracle: specification (the one resolver every
    /// command that takes a project as scope reads it by).
    #[test]
    fn a_scope_names_a_project_by_its_directory_or_file_and_hands_back_anything_else() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let project = at.join("atomos.project.yaml");
        std::fs::write(&project, "name: p\n").expect("written");
        let machine = at.join("gw.atomos.yaml");
        std::fs::write(&machine, "keyboard: us\n").expect("written");
        let empty = at.join("empty");
        std::fs::create_dir(&empty).expect("made");
        assert_eq!(
            super::scoped(Some(at)).expect("read").ok(),
            Some(project.clone())
        );
        assert_eq!(
            super::scoped(Some(&project)).expect("read").ok(),
            Some(project)
        );
        assert_eq!(
            super::scoped(Some(&machine)).expect("read").err(),
            Some(machine.as_path())
        );
        let said = format!("{:#}", super::scoped(Some(&empty)).expect_err("none there"));
        assert!(said.ends_with("holds no atomos.project.yaml: a project is a directory with one; `atomos init` makes one"), "{said}");
    }
}
