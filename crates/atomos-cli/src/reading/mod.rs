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
//! **A command runs only for a build** (R139-7): a reading runs a
//! variable's command only where the command that reads holds the build's
//! grant -- `atomos build`, `test`, `install`, `publish` ([`located_with`],
//! made by `crate::build::granted`). Every other reading -- `validate`,
//! `diff`, `doc`, every verb that reads a project to show or to change it --
//! runs none ([`NOT_RUNNING`]): the variable is filled with its stand-in and
//! said as a command's value not run here, and a refusal at a place the
//! stand-in stands waits for the build ([`Waits`]), said, never silent.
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

mod one;
mod waits;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::{Context as _, Error};
use atomos_config::error::Location;
use atomos_config::inputs;
use atomos_config::substitution::Standing;
use atomos_config::warnings::{self, Said, Warning};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_engine::variables::{Commands, StandIn};
use atomos_output::{Output, Route, Summary};
use atomos_syscall_process::bounded;

use self::one::Unfilled;
use self::waits::{not_run, standing_at, standing_in, waited};

pub(crate) use self::waits::{Waiting, Waits, said_waiting, unkept, waiting};
pub(crate) use one::{Beside, Elsewhere};

/// The four steps of reading a configuration, put on a route before they run.
pub(crate) struct Reading {
    read: usize,
    check: usize,
    inputs: usize,
    secrets: usize,
    /// Whether the step that checks the build's inputs says too what a
    /// build on this computer would lack of what it provides
    /// ([`crate::build::provided`]): `validate`'s reading, which says it,
    /// where a build has said it before it reads.
    provided: bool,
}

impl Reading {
    /// The steps, at the end of the route as it is.
    pub(crate) fn on(route: &Route) -> Self {
        Self {
            read: route.add("Read configuration and resolve variables"),
            check: route.add("Check schema and coherence"),
            inputs: route.add("Check build inputs on this machine"),
            secrets: route.add("Check secret references against the vault"),
            provided: false,
        }
    }

    /// [`Reading::on`], its step that checks the build's inputs looking too
    /// for what a build on this computer reads that it provides, where a
    /// build looks for it by default ([`Read::lacking`]).
    pub(crate) fn providing(route: &Route) -> Self {
        Self {
            provided: true,
            ..Self::on(route)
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
    /// The configuration itself, its variables put in and checked, with
    /// its claims: derived once for every reader of the value it has, and
    /// anew once a binding changes it ([`atomos_config::expectations::Claimed`]).
    pub(crate) config: atomos_config::expectations::Claimed,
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
    /// Each refusal of another machine's file of the project that told it
    /// nothing, said as a warning ([`Read::noted`]).
    pub(crate) refused: Vec<Elsewhere>,
    /// What a build of it on this computer would lack of what this computer
    /// provides, where the reading looked ([`Reading::providing`]): a
    /// statement of what a build here still needs, never a refusal of the
    /// configuration, which is valid whichever computer holds its keys.
    pub(crate) lacking: Vec<crate::build::provided::Lacking>,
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
        /// Whether the command is about every machine of the project: each
        /// machine's file is then its own to refuse, and a refusal of
        /// another's is never a warning of this one's
        /// ([`Resolution::machine_of_every`]).
        whole: bool,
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

    /// Whether a value of any file of its project is a command's not run
    /// (R139-7): what a machine is told of the others may hold another's
    /// stand-in. A file of its own, no project's, holds none of another's.
    pub(crate) fn waiting(&self) -> bool {
        matches!(self, Self::Machine { project, .. } if project.waiting())
    }

    /// `error`, a refusal of what was read of the machine, its refusals at
    /// a value not run of a file of its project waiting for the build
    /// ([`Waits`]): what is refused past the reading -- by its binding, a
    /// module, what the build would gather -- waits as what the reading
    /// refuses does. Of a place that is not [`waiting`](Self::waiting), as
    /// it is.
    pub(crate) fn waited(&self, error: Error) -> Error {
        match self {
            Self::Machine { project, .. } if project.waiting() => project.waited(error),
            _ => error,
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

    /// The machine's configuration as its project assembles it, before
    /// anything binds it -- each file read once for the command
    /// ([`Resolution`]) -- and none for a file of its own, or where its
    /// project's files do not assemble it: its reading says why.
    pub(crate) fn assembled(&self) -> Option<atomos_config::schema::Config> {
        let Self::Machine {
            project,
            name,
            whole,
            ..
        } = self
        else {
            return None;
        };
        let asked = if *whole {
            project.machine_of_every(name)
        } else {
            project.machine(name)
        };
        asked.ok().map(|asked| asked.machine.config.into_config())
    }

    /// Where what is the whole instance's rather than one machine's is kept
    /// -- the project's CA root, which every machine's devices trust, and the
    /// project's one Secure Boot db key and certificate, which every machine
    /// is signed with (D-20261213-0062): beside the configuration, or beside
    /// the project, above its machines' own.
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

/// [`places`], each read as `commands` says: a command that builds an
/// image runs what its variables name, with the build's grant.
///
/// # Errors
///
/// As [`located`].
pub(crate) fn places_with(named: Option<&Path>, commands: Commands) -> Result<Vec<Place>, Error> {
    located_with(named, commands).map(|located| located.places)
}

/// What a reading that builds no image does with a variable's command:
/// runs none, and puts in its stand-in (R139-7). Every verb reads so but
/// those the build's grant is given to (`crate::build::granted`).
pub(crate) const NOT_RUNNING: Commands = Commands::NotRun(StandIn::First);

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
    located_with(named, NOT_RUNNING)
}

/// [`located`], every file of the project resolved as `commands` says --
/// for a command that builds an image, every variable's command run, with
/// the build's grant (R139-7).
///
/// # Errors
///
/// As [`located`].
pub(crate) fn located_with(named: Option<&Path>, commands: Commands) -> Result<Located, Error> {
    match what_was_given(named)? {
        Given::Alone(place) => Ok(Located::alone(place)),
        Given::Project(project, only) => of_the_project(&project, only, reminded, commands),
    }
}

/// [`located`] of a project that is compared and never built -- the
/// baseline `atomos diff` holds a project to -- with nothing to say of its
/// administrators' keys: their days are the project's as it is now, and a
/// key since renewed or retired is no reason to refuse its past. Its
/// commands run none, each variable's stand-in of the form `stand_in`.
///
/// # Errors
///
/// As [`located`], but for its administrators' keys.
pub(crate) fn located_without_reminders(named: &Path, stand_in: StandIn) -> Result<Located, Error> {
    match what_was_given(Some(named))? {
        Given::Alone(place) => Ok(Located::alone(place)),
        Given::Project(project, only) => of_the_project(
            &project,
            only,
            |_, _, _| Ok(Vec::new()),
            Commands::NotRun(stand_in),
        ),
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
    commands: Commands,
) -> Result<Located, Error> {
    let (project, only) = match what_was_given(named)? {
        Given::Project(project, only) => (project, only),
        Given::Alone(image) => anyhow::bail!(
            "{} is an image, built already: a record is one machine's of a project, and a build \
             from it builds that machine again (Q-328)",
            image.file().display()
        ),
    };
    Taken {
        project: project.clone(),
        variables,
        whole: true,
    }
    .kept()?;
    of_the_project(&project, only, reminded, commands)
}

/// The file `named` names where it is no machine of a project -- an image,
/// built already, which [`located`] takes as it is -- none where it names a
/// project or its machines: what a command of a project's machine refuses
/// in its own words before it reads anything of it.
///
/// # Errors
///
/// As [`located`], what is named is no project's and nothing to take alone.
pub(crate) fn alone_given(named: Option<&Path>) -> Result<Option<PathBuf>, Error> {
    Ok(match what_was_given(named)? {
        Given::Alone(place) => Some(place.file().to_owned()),
        Given::Project(..) => None,
    })
}

/// Whether a variable of any file of the project whose file is `project`
/// is a command's, read as every command but the build's reads it
/// ([`NOT_RUNNING`]): what a raise of its lock list takes from a record of
/// its builds, and looks for a record for (D-20261230-0800). A file a value
/// not run is refused in waits for the build, which only a command's value
/// does.
///
/// # Errors
///
/// The project's file does not read, or a variable of it that is no
/// command's cannot be filled.
pub(crate) fn commanded(project: &Path) -> Result<bool, Error> {
    match resolution(project) {
        Ok(resolution) => Ok(resolution.waiting()),
        Err(error) if error.is::<Waits>() => Ok(true),
        Err(error) => Err(error),
    }
}

/// For a raise of the lock list of the project whose file is `project`
/// (D-20261230-0800): every file of it resolved from here on takes a
/// command's value as the record's `variables` name it, its command not
/// run, and reads every other variable as it is now
/// ([`atomos_engine::variables::Taking::Commands`]).
///
/// # Errors
///
/// A second record in one invocation.
pub(crate) fn taking_commands(
    project: &Path,
    variables: Vec<atomos_engine::manifest::Variable>,
) -> Result<(), Error> {
    Taken {
        project: project.to_owned(),
        variables,
        whole: false,
    }
    .kept()
}

/// Said where one invocation would take a second record: `--from-record`
/// names one, and a build from it is one machine's.
const ONE_RECORD: &str = "a build from a record takes one record of its project, and this \
                          invocation has taken another already";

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
/// `only` names, what is to be said of its keys `reminded`, its files
/// resolved as `commands` says.
fn of_the_project(
    project: &Path,
    only: Only,
    reminded: impl Fn(&Path, &str, &atomos_config::project::Project) -> Result<Vec<Warning>, Error>,
    commands: Commands,
) -> Result<Located, Error> {
    let resolution = resolution_with(project, commands)?;
    let (display, read) = (&resolution.display, &resolution.project);
    let reminders = reminded(project, display, read)?;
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
        .map(|entry| resolution.place(entry, matches!(only, Only::Every)))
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
/// every use of the recovery key no administrator confirmed yet (Q-384),
/// and an emergency sheet that says otherwise than the project, whose file
/// is `project`, does now (roadmap M18.28).
fn reminded(
    project: &Path,
    display: &str,
    read: &atomos_config::project::Project,
) -> Result<Vec<Warning>, Error> {
    let today = atomos_vault::administrator::Day::today();
    let mut reminders = atomos_config::schema::administrators::reminders(
        display,
        &read.administrators,
        today,
        own_public_key().as_ref(),
    )?;
    reminders.extend(atomos_config::schema::recovery::notices(
        display,
        read.recovery.as_ref(),
        today,
    )?);
    let root = crate::admin::sheet::root(project);
    let now = atomos_config::schema::recovery::Now {
        name: &read.name.value,
        domain: read.domain.as_ref().map(|domain| domain.value.as_str()),
        root: root.as_deref(),
    };
    let sheet = (read.recovery.as_ref(), read.administrators.as_slice());
    let outdated = atomos_config::schema::recovery::outdated;
    reminders.extend(outdated(display, sheet, now)?);
    reminders.extend(recovery_warnings());
    Ok(reminders)
}

/// The public half of the administrator key of the person at the keyboard,
/// beside the key as `<key>.pub`, where it is there and reads: whose
/// reminders are said to them. Read without its passphrase, and nobody's
/// where it is not there.
pub(crate) fn own_public_key() -> Option<atomos_vault::administrator::PublicKey> {
    crate::vault::public_key().ok()
}

/// What [`located`] found to say of the project's administrators' keys, said
/// as the command's other warnings are: at its end ([`to_say`]).
pub(crate) fn remind(output: &Output, reminders: &[Warning]) {
    for reminder in to_say(output, reminders) {
        warn(output, reminder);
    }
}

/// Of `reminders`, what this run says -- each said or answered by the
/// command, `diff --json` among them: every one but a use of the recovery
/// key confirmed that this computer has said already, as such a use is said
/// once on each computer, at its first command after the confirmation
/// ([`crate::brake::unsaid`]); the others first, the closings last. Where
/// this computer cannot keep what it said, why is said, once in the run.
pub(crate) fn to_say<'a>(output: &Output, reminders: &'a [Warning]) -> Vec<&'a Warning> {
    let (closings, mut said): (Vec<&Warning>, Vec<&Warning>) = reminders
        .iter()
        .partition(|reminder| reminder.entry.id == warnings::RECOVERY_KEY_USE_CONFIRMED.id);
    let (unsaid, unkept) = crate::brake::unsaid(
        closings
            .iter()
            .map(|closing| closing.text.clone())
            .collect(),
        crate::brake::said_list().as_deref(),
    );
    said.extend(
        closings
            .into_iter()
            .filter(|closing| unsaid.contains(&closing.text)),
    );
    if let Some(why) = crate::brake::UNKEPT.first(unkept) {
        output.note(&why);
    }
    said
}

/// Whether the file `named` is a configuration -- text -- rather than an
/// image, by what it begins with.
fn configuration(named: &Path) -> Result<bool, Error> {
    // Its beginning alone, the one bounded read's prefix.
    let start = std::fs::File::open(named)
        .and_then(|file| bounded::prefix(file, crate::testing::LOOKED_AT as u64))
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
/// decision 0282): the project, and its variables as they were filled --
/// a command's not run ([`NOT_RUNNING`]).
///
/// # Errors
///
/// The file does not read, a variable cannot be filled, or a `${name}` in it
/// is refused -- one at a value not run waits ([`Waits`]).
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
    project_read_with(path, display, source, NOT_RUNNING)
        .map(|(read, resolved, _)| (read, resolved))
}

/// [`project_read`], its variables resolved as `commands` says, and
/// where in it the values not run stand.
fn project_read_with(
    path: &Path,
    display: &str,
    source: &str,
    commands: Commands,
) -> Result<
    (
        atomos_config::project::Project,
        atomos_engine::variables::Resolved,
        Vec<Standing>,
    ),
    Error,
> {
    as_read(display, source);
    let resolved = resolved(
        path,
        display,
        source,
        Some((path, atomos_config::project::FILE)),
        commands,
    )?;
    let standing = standing_in(display, source, &not_run(&resolved))?;
    let scope = atomos_config::substitution::Scope {
        own: Some(&resolved.values),
        project: None,
    };
    let read = atomos_config::project::read_with(display, source, &scope).map_err(|refused| {
        waited(refused.into(), &|file, at| {
            (file == display)
                .then(|| standing_at(&standing, at))
                .flatten()
        })
    })?;
    Ok((read, resolved, standing))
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
    /// Where in the project's file a value not run stands.
    standing: Vec<Standing>,
    /// What its every file's resolution does with a variable's command:
    /// runs it, for a command that builds an image, or runs none.
    commands: Commands,
    /// Every machine's file, read and its variables resolved.
    written: OnceLock<Written>,
    /// Every machine, assembled.
    assembled: OnceLock<Assembled>,
    /// That what the machines need of each other is met (Q-464): judged
    /// once, where it is met, by one asker at a time -- the command's
    /// machines built at once ask on threads of their own, and the others
    /// wait for the one judging rather than judge beside it.
    met: Mutex<bool>,
    /// What [`Resolution::elsewhere`] said of another machine's refused
    /// file, each once for the command, however often and on whichever
    /// thread a machine of it is read ([`one::unsaid`]).
    said: Mutex<BTreeSet<String>>,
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
    /// Its own variables, filled: none where the file's text or its
    /// declarations are refused, which reading it says again
    /// ([`Resolution::image_file`]), or one of them cannot be filled
    /// (`unfilled`) -- one machine's refusal among the project's, which a
    /// command about another may say as a warning.
    variables: Option<atomos_engine::variables::Resolved>,
    /// The variable of its own that could not be filled, where one could
    /// not.
    unfilled: Option<Unfilled>,
    /// Where in it a value not run stands -- its own or its project's.
    standing: Vec<Standing>,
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
    /// A machine of a project: the project, the machine's name, and whether
    /// the command is about every machine of it.
    Machine(&'p Resolution, &'p str, bool),
}

/// One machine of a project as a command has it once assembled.
#[derive(Clone)]
pub(crate) struct Machine {
    /// Its name, its entry's.
    pub(crate) name: String,
    /// Its configuration, with its claims: derived once for the command,
    /// by whichever reader asks first -- the firewall's proof, which what
    /// the machines need of each other asks ([`crate::module::needs_met`]),
    /// or its findings as it is read -- and read by every other, the
    /// machine as each command reads it ([`checked`]) included.
    pub(crate) config: atomos_config::expectations::Claimed,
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
    resolution_with(project, NOT_RUNNING)
}

/// [`resolution`], every file of the project resolved as `commands` says.
///
/// # Errors
///
/// As [`resolution`].
fn resolution_with(project: &Path, commands: Commands) -> Result<Arc<Resolution>, Error> {
    resolution_from(project, hand_written(project)?, commands)
}

/// [`resolution`], of `source` in place of what the file at `project` holds
/// now: the project as a command is about to write it, read -- its machines
/// with it -- before anything is written. For reading alone, never to hold
/// the vault to: it holds text the file does not.
///
/// # Errors
///
/// As [`resolution`].
pub(crate) fn resolution_of(project: &Path, source: String) -> Result<Arc<Resolution>, Error> {
    resolution_from(project, source, NOT_RUNNING)
}

/// [`resolution_with`], of `source` as the project's file.
///
/// # Errors
///
/// As [`resolution`].
fn resolution_from(
    project: &Path,
    source: String,
    commands: Commands,
) -> Result<Arc<Resolution>, Error> {
    let display = project.display().to_string();
    let (mut read, variables, standing) = project_read_with(project, &display, &source, commands)?;
    // The generation of each secret its workloads project, as the vault
    // beside it says it in the clear (roadmap M5.37). A vault that does
    // not read leaves none: the project reads without it, and the vault
    // is said where it is read for what it holds -- a machine's secrets
    // checked against its names ([`secrets`]), a command that opens it.
    read.generations =
        crate::vault::generations(&crate::vault::beside(project)).unwrap_or_default();
    Ok(Arc::new(Resolution {
        file: project.to_owned(),
        display,
        source,
        project: read,
        variables,
        standing,
        commands,
        written: OnceLock::new(),
        assembled: OnceLock::new(),
        met: Mutex::new(false),
        said: Mutex::default(),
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
            standing: Vec::new(),
            commands: NOT_RUNNING,
            written: OnceLock::new(),
            assembled: OnceLock::new(),
            met: Mutex::new(false),
            said: Mutex::default(),
        }),
        name: name.to_owned(),
        file: file.to_owned(),
        whole: false,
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

    /// The machine of `entry`, the project's -- `whole`, of a command about
    /// every machine of it ([`Place::Machine`]).
    fn place(self: &Arc<Self>, entry: &atomos_config::project::Entry, whole: bool) -> Place {
        Place::Machine {
            project: Arc::clone(self),
            name: entry.name.value.to_string(),
            file: crate::program::directory_of(&self.file).join(entry.file()),
            whole,
        }
    }

    /// Every machine of the project, in its order, as a command about every
    /// one of them has it.
    pub(crate) fn places(self: &Arc<Self>) -> Vec<Place> {
        self.project
            .machines
            .iter()
            .map(|entry| self.place(entry, true))
            .collect()
    }

    /// Every machine's file, read and its own variables resolved -- once,
    /// however many machines it describes: a pair's members are of one
    /// file, and its commands answer once for both.
    ///
    /// # Errors
    ///
    /// A machine's file is not there or does not read; or, in a build from
    /// a record, a variable of it cannot be filled.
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
                // project's. A text or declarations refused, or a variable
                // that cannot be filled, are the file's refusal, said as it
                // is read -- but in a build from a record, which holds every
                // file of the project to it, where any difference stops the
                // reading here.
                let (variables, unfilled) = match resolved(
                    &file,
                    &display,
                    &source,
                    Some((&self.file, &named)),
                    self.commands,
                ) {
                    Ok(variables) => (Some(variables), None),
                    Err(refused) if refused.is::<atomos_config::error::Error>() => (None, None),
                    Err(refused) => {
                        let unresolved =
                            refused.downcast::<atomos_engine::variables::Unresolved>()?;
                        anyhow::ensure!(!Taken::any_of(&self.file), unresolved);
                        (None, Some(Unfilled::of(&unresolved)))
                    }
                };
                // Its own values not run, and its project's, which it
                // knows (T4) -- none of a file refused before a value is
                // put into it.
                let standing = match &variables {
                    Some(variables) => {
                        let mut not_run_here = not_run(variables);
                        not_run_here.extend(not_run(&self.variables));
                        standing_in(&display, &source, &not_run_here)?
                    }
                    None => Vec::new(),
                };
                of_entry.push(files.len());
                files.push(MachineFile {
                    file: named,
                    display,
                    source,
                    variables,
                    unfilled,
                    standing,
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
                atomos_config::project::assemble_every(&self.project, &self.display, read)
                    .map_err(|refused| self.waited(refused.into()))?;
            let machines: Vec<Machine> = assembled
                .into_iter()
                .zip(&written.of_entry)
                .zip(used)
                .map(|(((entry, _, config), &file), used)| {
                    self.made(entry, config, &used, written.files[file].variables.as_ref())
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

    /// The machine of `entry`, assembled as `config` from its file, which
    /// uses the variables `used` and fills its own as `own`: its inputs are
    /// the project's variables its configuration holds -- those the
    /// project's file uses, and those its own file does -- and its own, and
    /// one only another machine uses is none of its.
    fn made(
        &self,
        entry: &atomos_config::project::Entry,
        config: atomos_config::schema::Config,
        used: &BTreeSet<String>,
        own: Option<&atomos_engine::variables::Resolved>,
    ) -> Machine {
        Machine {
            name: entry.name.value.to_string(),
            config: atomos_config::expectations::Claimed::new(config),
            variables: self
                .variables
                .how
                .iter()
                .filter(|filled| {
                    self.project.used.contains(&filled.name) || used.contains(&filled.name)
                })
                .chain(own.iter().flat_map(|variables| &variables.how))
                .cloned()
                .collect(),
        }
    }

    /// Whether what the project's machines need of each other is met
    /// (Q-464), as `judge` says of every machine assembled: judged the first
    /// time it is asked, and, where it is met, met for the command -- it is
    /// a fact of every machine together, which nothing in the run changes.
    /// What is not met is judged again by whoever asks, and said to them.
    /// One asker judges at a time: another, on another thread of the
    /// command, waits for its verdict, and where it is met, judges nothing
    /// (simpler-r34-4: the machines of a project built at once).
    ///
    /// # Errors
    ///
    /// As [`Resolution::assembled`], and what `judge` refuses.
    pub(crate) fn met<Unmet>(
        &self,
        judge: impl FnOnce(&[Machine]) -> Result<Result<(), Unmet>, Error>,
    ) -> Result<Result<(), Unmet>, Error> {
        let mut met = self.met.lock().unwrap_or_else(PoisonError::into_inner);
        if *met {
            return Ok(Ok(()));
        }
        let judged = judge(self.machines()?)?;
        *met = judged.is_ok();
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
        let project = self.variables.how.iter().filter_map(|filled| {
            atomos_engine::variables::written(atomos_config::project::FILE, filled)
        });
        let machines = self.written()?.files.iter().flat_map(|written| {
            written
                .variables
                .iter()
                .flat_map(|variables| &variables.how)
                .filter_map(|filled| atomos_engine::variables::written(&written.file, filled))
        });
        Ok(project.chain(machines).collect())
    }

    /// Whether a value of any of its files is a command's not run: the
    /// project's own, or a machine's file's that is read.
    fn waiting(&self) -> bool {
        let not_run = |filled: &atomos_engine::variables::Filled| {
            filled.had == atomos_engine::variables::Had::NotRun
        };
        self.variables.how.iter().any(not_run)
            || self.written().is_ok_and(|written| {
                written
                    .files
                    .iter()
                    .flat_map(|file| &file.variables)
                    .any(|variables| variables.how.iter().any(not_run))
            })
    }

    /// The variables not run whose values stand at `at` of the file the
    /// commands name `file`, where one of the project's files is that and
    /// one stands there.
    fn standing(&self, file: &str, at: Location) -> Option<Vec<String>> {
        if file == self.display {
            return standing_at(&self.standing, at);
        }
        self.written
            .get()?
            .files
            .iter()
            .find(|written| written.display == file)
            .and_then(|written| standing_at(&written.standing, at))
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
        for (index, entry) in self.project.machines.iter().enumerate() {
            // Every file's refusals, each file read whatever another's says:
            // what a person mends in one pass (D-20261225-0413-6).
            match self.image_file(written, index) {
                Ok(machine) => read.push((
                    entry,
                    written.files[written.of_entry[index]].display.clone(),
                    machine,
                )),
                Err(error) => refused.push(error),
            }
        }
        if let Some(refused) = atomos_config::error::Error::every(refused) {
            return Err(self.waited(refused.into()));
        }
        Ok(read)
    }

    /// `error`, a refusal at a value not run of any file of the project
    /// waiting for the build ([`waited`]).
    fn waited(&self, error: Error) -> Error {
        waited(error, &|file, at| self.standing(file, at))
    }

    /// `refused`, a refusal of one of the project's files, its refusals at
    /// a value not run taken out to wait for the build ([`waited`]): what is
    /// left of it, where anything is.
    fn standing_left(
        &self,
        refused: atomos_config::error::Error,
    ) -> Option<atomos_config::error::Error> {
        self.waited(refused.into()).downcast().ok()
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
/// What reads the project's own file alone -- each workload's dashboards
/// and security documents -- is checked whatever its machines' files hold,
/// a refusal at a value not run waiting for the build as the reading's do;
/// what reads the machines' files too -- the workloads' findings and their
/// observation plan -- is made by no command where one of those files
/// waits for the build ([`Platform::unmade`]).
///
/// # Errors
///
/// A machine's file that does not read; a workload's placement on a
/// machine that provides a network; a workload's dashboard file that does
/// not read or that its check refuses; two workloads of one name observed
/// apart.
pub(crate) fn platform(project: &Resolution) -> Result<Platform, Error> {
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
        on_its_own(
            project,
            atomos_config::observation::dashboards::read(&observed, "workloads", base, domain),
        )?;
    }
    // Each workload's security documents, held to the digest its image is
    // pinned by (decision 0281, R3), read beside the project's file.
    for workload in &project.project.workloads {
        on_its_own(
            project,
            atomos_config::inputs::workload_documents(&project.display, base, workload),
        )?;
    }
    match of_the_machines(project).map_err(|error| project.waited(error)) {
        Err(error) if error.is::<Waits>() => Ok(Platform {
            unmade: true,
            ..Platform::default()
        }),
        made => made,
    }
}

/// A check of the project's own file, `checked`, made on its own: a
/// refusal at a value not run waits for the build, and the checks after it
/// are made ([`went_on`]).
///
/// # Errors
///
/// `checked`'s refusal, where any of it stands.
fn on_its_own<T>(
    project: &Resolution,
    checked: Result<T, atomos_config::error::Error>,
) -> Result<(), Error> {
    checked
        .map(|_| ())
        .or_else(|error| went_on(project.waited(error.into())))
}

/// What [`platform`] reads of the machines' files too: the workloads'
/// findings and their observation plan.
///
/// # Errors
///
/// As [`platform`]: a refusal at a value not run among them, unparted.
fn of_the_machines(project: &Resolution) -> Result<Platform, Error> {
    let files = project.image_files()?;
    let read: Vec<(
        &atomos_config::project::Entry,
        &str,
        &atomos_config::project::ImageFile,
    )> = files
        .iter()
        .map(|(entry, path, machine)| (*entry, path.as_str(), machine))
        .collect();
    let mut shown = atomos_config::workload::shown::of(&project.project, &project.display, &read)?;
    // From what size each member of a site's cluster holds what stands on
    // it (roadmap M5.288), by its machine's configuration as assembled.
    let members: Vec<(&str, &atomos_config::schema::Config)> = project
        .machines()?
        .iter()
        .filter(|machine| machine.config.cluster.is_some())
        .map(|machine| (machine.name.as_str(), &*machine.config))
        .collect();
    let sizes = atomos_config::workload::shown::sizes(&shown.asked, &members);
    shown.said.extend(sizes);
    let observation =
        atomos_config::observation::of_project(&project.project, &project.display, &read)?.map(
            |plans| {
                plans
                    .iter()
                    .flat_map(atomos_config::observation::said)
                    .collect()
            },
        );
    Ok(Platform {
        shown,
        observation,
        unmade: false,
    })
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
    /// Whether the workloads' findings and their observation plan were made
    /// by no command: a machine's file, or what they read of it, waits for
    /// the build (R139-7), and `atomos build` makes neither.
    pub(crate) unmade: bool,
}

/// The entries of the project's vault `vault` that no machine of the project
/// refers to. Read without a passphrase: the names are in the clear. What
/// the build keeps there of its own -- a machine's vault and its passphrase
/// -- is in the vault's compartments, which are no entries; what the
/// command line keeps there for itself -- the admission register's seeds
/// and checkpoint, the project ledger's -- is no machine's to refer to, and
/// never one kept for nothing ([`crate::register::ENTRIES`], the one list
/// of them).
fn unused(vault: &Path, referred: &BTreeSet<String>) -> Result<Vec<String>, Error> {
    if !vault.exists() {
        return Ok(Vec::new());
    }
    Ok(crate::vault::names(vault)?
        .into_iter()
        .filter(|name| {
            !referred.contains(name) && !crate::register::ENTRIES.contains(&name.as_str())
        })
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
/// project as the record names them ([`located_from`]). A command a
/// variable names is not run ([`NOT_RUNNING`]).
///
/// Answers the configuration as the commands name it, and what was read.
pub(crate) fn checked(
    place: &Place,
    route: &Route,
    reading: &Reading,
) -> Result<(String, Read), Error> {
    checked_with(place, route, reading, NOT_RUNNING)
}

/// The table of standing compiled from the project's admission register
/// into `config`, of a machine of a project as `read` gathered it, which
/// its machines' images carry (decision 0379 item 15, as amended on
/// 2026-12-31): compiled as every command that reads the configuration
/// reads it, so that what is checked and planned is what is built -- entry
/// by entry, each entry the register refused said. Whether the register
/// was begun as the names the project's vault keeps in the clear tell it:
/// `atomos build` asks the opened vault again where they cannot tell
/// ([`crate::register::untold`]).
fn standing_of(
    config: &mut atomos_config::schema::Config,
    read: &Gathered<'_>,
    route: &Route,
) -> Result<(), Error> {
    if let (Gathered::Machine(project, ..), Some(published)) = (read, config.published.as_mut()) {
        published.standing = crate::register::standing(
            project.file(),
            crate::vault::begun::Sight::Unopened,
            route.output(),
        )?;
    }
    Ok(())
}

/// [`checked`], a file of no project's resolved as `commands` says, and a
/// machine of a project as its project was ([`located_with`]): for a
/// build, `commands` its grant.
pub(crate) fn checked_with(
    place: &Place,
    route: &Route,
    reading: &Reading,
    commands: Commands,
) -> Result<(String, Read), Error> {
    let path = place.file();
    let display = path.display().to_string();
    // A machine's file with no project beside it is atomos's own -- the
    // prober's -- read as the one machine of a project that declares nothing
    // else, called as its file is named: it knows its own variables alone.
    let read = route.run(reading.read, || match place {
        Place::File(_) => {
            let source = hand_written(path)?;
            let variables = resolved(path, &display, &source, None, commands)?;
            Ok(Gathered::Alone(source, variables))
        }
        // The project's machines' files, read and resolved by the first
        // machine of the command that is read, and by none after it.
        Place::Machine {
            project,
            name,
            whole,
            ..
        } => project
            .written()
            .map(|_| Gathered::Machine(project, name, *whole)),
    })?;

    // Three parts, in order: syntax and coherence, then the inputs. The last is
    // the only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let (config, referred, variables, refused) = route.run(reading.check, || {
        let (config, referred, variables, refused) = match &read {
            Gathered::Machine(project, name, whole) => {
                let asked = if *whole {
                    project.machine_of_every(name)?
                } else {
                    project.machine(name)?
                };
                // Said as it is read, whatever the command goes on to do.
                project.elsewhere(route.output(), &asked.machine.config, &asked.refused);
                // Judged of the project's machine, whose claims the command
                // derives once whoever asks first -- its copies share them
                // -- and taken as it is.
                sound(&display, &asked.machine.config)
                    .or_else(|error| went_on(place.waited(error)))?;
                (
                    asked.machine.config,
                    Some(asked.referred),
                    asked.machine.variables,
                    asked.refused,
                )
            }
            Gathered::Alone(source, variables) => {
                let config =
                    atomos_config::expectations::Claimed::new(atomos_config::project::alone_with(
                        &display,
                        &named_by_its_file(path),
                        source,
                        &atomos_config::substitution::Scope {
                            own: Some(&variables.values),
                            project: None,
                        },
                    )?);
                sound(&display, &config).or_else(|error| went_on(place.waited(error)))?;
                (config, None, variables.how.clone(), Vec::new())
            }
        };
        Ok::<_, anyhow::Error>((config, referred, variables, refused))
    })?;
    let lacking = route.run(reading.inputs, || inputs_checked(place, &config, reading))?;
    let (secrets, unused) = route.run(reading.secrets, || {
        let project = match &read {
            Gathered::Machine(resolution, ..) => Some(resolution.project()),
            Gathered::Alone(..) => None,
        };
        let secrets = secrets(&display, &config, place.home(), project)?;
        let unused = match &referred {
            Some(referred) => unused(&crate::vault::beside(place.home()), referred)?,
            None => Vec::new(),
        };
        Ok::<_, anyhow::Error>((secrets, unused))
    })?;
    let mut config = config;
    standing_of(&mut config, &read, route)?;
    // What the record of a build of it names: every variable filled, of
    // every file read -- a file of no project's by its own name.
    let recorded = match read {
        Gathered::Machine(project, ..) => project.recorded()?,
        Gathered::Alone(_, variables) => {
            let file = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            variables
                .how
                .iter()
                .filter_map(|filled| atomos_engine::variables::written(&file, filled))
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
            refused,
            lacking,
        },
    ))
}

/// The inputs of `config`, the machine at `place`, checked on this computer:
/// every path it names, refused where it is not there; and, where `reading`
/// looks for them ([`Reading::providing`]), what a build of it here would
/// lack of what this computer provides ([`crate::build::provided`]),
/// looked for where a build looks by default -- its programs beside this
/// one, the machine's keys in its own of the project's keys -- for what
/// ships.
///
/// # Errors
///
/// A path it names that is not there, where that refusal does not wait
/// for the build ([`went_on`]), and as
/// [`crate::build::provided::Provided::lacking`].
fn inputs_checked(
    place: &Place,
    config: &atomos_config::schema::Config,
    reading: &Reading,
) -> Result<Vec<crate::build::provided::Lacking>, Error> {
    inputs::check(config, place.file(), place.project())
        .or_else(|error| went_on(place.waited(error.into())))?;
    if !reading.provided {
        return Ok(Vec::new());
    }
    let registry = atomos_modules::registry().context("building the module registry")?;
    crate::build::provided::Provided::of(
        place,
        config,
        &registry,
        (
            &crate::program::Where::default(),
            crate::program::Wanted::WhatShips,
        ),
    )
    .lacking()
}

/// What is asked of a configuration once it reads, whichever way it was
/// written: its findings read off its claims, derived of it as it is read
/// where a reader of the command did not derive them already.
fn sound(display: &str, config: &atomos_config::expectations::Claimed) -> Result<(), Error> {
    // A finding about the configuration builds only acknowledged, with a
    // reason (decision 0154).
    atomos_config::warnings::acknowledged(display, config)?;
    // The sockets the configuration names itself are held to the settings'
    // rules here, before anything is built: whether the rest is bound is
    // the binding's to say ([`crate::machine::bound`]), with or without a file.
    crate::machine::settings_for(display, config, None)?;
    Ok(())
}

/// A check of a configuration that was read, gone on from where every
/// refusal of it waits for the build ([`Waits`]): each is said as it was
/// found ([`said_waiting`]), and the checks after it are made -- a
/// refusal one of them finds is never left unsaid behind one that waits.
///
/// # Errors
///
/// `error`, where any refusal of it stands.
fn went_on(error: Error) -> Result<(), Error> {
    if error.is::<Waits>() {
        Ok(())
    } else {
        Err(error)
    }
}

/// Resolve every `vault:` reference against the vault beside `path`, what
/// the configuration keeps beside it ([`Place::home`]); `project` is its
/// project as the reading read it, where it is a machine of one, which says
/// what makes a vault not there ([`crate::vault::made_by`]).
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
    project: Option<&atomos_config::project::Project>,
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
        return Ok(Secrets::NoVault {
            names,
            vault,
            made_by: crate::vault::made_by(path, project),
        });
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
        // And so is what a workload's `generated` names (roadmap M5.37).
        let generated = config.cluster.iter().any(|cluster| {
            cluster
                .secrets
                .iter()
                .any(|named| named.generated && named.entry == *reference.entry)
        });
        if generated || derived.iter().any(|key| key.entry == *reference.entry) {
            unmade.insert(format!("{} (for {})", reference.entry, reference.field));
            continue;
        }
        // A device's preshared key is kept by the one command that writes a
        // device, never set by hand: `vault set` takes no name of atomos's
        // own (decision 0066, D-20261229-2152-19).
        let remedy = atomos_config::schema::wireguard::preshared_of(&reference.entry).map_or_else(
            || {
                format!(
                    "put it in with `atomos vault set {display} {}`, or refer to one that is \
                     there",
                    reference.entry
                )
            },
            |(network, peer)| {
                format!(
                    "keep the device's preshared key with `atomos vpn add {peer} --network \
                     {network} --key <its public key>`, which makes one and shows it once for \
                     the device's side, or takes the one its side made with --preshared-key"
                )
            },
        );
        // Said of the file it is written in: a value the project gave, of
        // the project's file and of the field as that file writes it.
        let place = config.place_of(reference.field, reference.at);
        let file = if place.in_project() {
            path.display().to_string()
        } else {
            display.to_owned()
        };
        let field = place.field();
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
    /// Whether a variable it was read with is a command's value not run
    /// (R139-7): what it makes depends on a value nobody has here.
    pub(crate) fn waiting(&self) -> bool {
        self.variables
            .iter()
            .any(|filled| filled.had == atomos_engine::variables::Had::NotRun)
    }

    /// What a summary says of every configuration it is about: its secrets,
    /// its variables, what the build decided, its protection matrix,
    /// `protection`, and what nothing builds yet.
    ///
    /// The decisions always, never behind a flag: a derived decision that is
    /// only visible to somebody who asked for it is a silent one for everybody
    /// else (§6a).
    pub(crate) fn told(
        &self,
        protection: &atomos_config::protection::matrix::Matrix,
        summary: &mut Summary,
    ) {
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
        let mut table = summary.table(["Decision", "Decided", "Why"]);
        for decision in atomos_config::decisions::derive(&self.config) {
            table.row([
                decision.about,
                decision.decided.as_str(),
                decision.because.as_str(),
            ]);
        }
        crate::protection::summed(protection, summary);
    }

    /// Every finding the configuration raises by itself -- its caveats, and
    /// what it says that nothing builds yet -- each with its acknowledgement,
    /// the vault's entries no machine refers to, and its SSH host
    /// certificate where it ends soon. Not every one a build raises: what
    /// the image and the archive say is the build's to add.
    pub(crate) fn warnings(&self) -> Vec<Said> {
        let raised = atomos_config::warnings::of_the_configuration(&self.config)
            .into_iter()
            // Where a machine's file is refused, what it refers to is not
            // known: what no other refers to is said with its refusal.
            .chain(
                (!self.unused.is_empty() && self.refused.is_empty()).then(|| {
                    atomos_config::warnings::Warning::new(
                        &atomos_config::warnings::VAULT_ENTRY_UNUSED,
                        format!(
                            "the project's vault holds {} that no machine of the project refers \
                             to: a secret kept for nothing is one more to lose, and the next to \
                             refer to one by that name gets whatever it is",
                            self.unused.join(", ")
                        ),
                    )
                }),
            )
            .chain(self.lagging.iter().cloned())
            .collect();
        atomos_config::warnings::said(&self.config, raised, None)
    }

    /// What a person should know about the configuration that is neither its
    /// summary nor wrong: said after the summary, as information of the
    /// catalogue.
    pub(crate) fn noted(&self, output: &Output) {
        // An entry no machine read refers to, which a refused file may.
        if !self.refused.is_empty() && !self.unused.is_empty() {
            output.finding(
                &atomos_config::warnings::ANOTHER_MACHINE_REFUSED,
                &format!(
                    "the project's vault holds {}, which no machine read refers to: a refused \
                     file may",
                    self.unused.join(", ")
                ),
            );
        }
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

/// The project's CA root a machine of a project is to trust, bound from the
/// first of `keys` that holds it -- the directory `--keys` names, then the
/// project's keys beside it, where the build that makes it writes it. In none, the
/// image trusts nothing of the instance's, and the configuration's warnings
/// say so (`instance-root-not-made`). What is said of the root where it ends
/// soon (`atomos_config::risk::ending_root`, Q-485), and of each machine's
/// issuing intermediate beside it that ends soon or ended
/// (`atomos_config::risk::ending_intermediates`, REQ-VAULT-366): every
/// machine's build and check says each of them.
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
                found = Some((*keys, file, root));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", file.display()));
            }
        }
    }
    let Some((kept, file, root)) = found else {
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
    let root = atomos_config::risk::ending_root(ends, now);
    let issuing = atomos_config::risk::ending_intermediates(&intermediates(kept)?, now);
    Ok(root.into_iter().chain(issuing).collect())
}

/// Each machine's issuing intermediate kept in `keys` beside the project's
/// CA root -- `ca-issuing-<machine>.crt`
/// ([`atomos_config::schema::vault::issuing_file`]), the newest a build of
/// the machine made -- with the moment it ends, in seconds since 1970, in
/// the order of the machines' names: what the risk analysis says of the
/// intermediates that end soon (REQ-VAULT-366).
///
/// # Errors
///
/// The directory, or such a file, that cannot be read, or a file that is
/// not one certificate.
fn intermediates(keys: &Path) -> Result<Vec<(String, i64)>, Error> {
    let listing = || format!("listing {}", keys.display());
    let mut found = Vec::new();
    for entry in std::fs::read_dir(keys).with_context(listing)? {
        let entry = entry.with_context(listing)?;
        let name = entry.file_name();
        let Some(machine) = name.to_str().and_then(|name| {
            let machine = name.strip_prefix("ca-issuing-")?.strip_suffix(".crt")?;
            (atomos_config::schema::vault::issuing_file(machine) == name).then_some(machine)
        }) else {
            continue;
        };
        let file = entry.path();
        let pem = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
        let ends = atomos_cryptography::certificate::Certificate::read_pem(&pem)
            .and_then(|certificate| certificate.not_after())
            .with_context(|| {
                format!(
                    "{} is not the certificate a build writes of machine {machine}'s issuing \
                     intermediate",
                    file.display()
                )
            })?;
        found.push((machine.to_owned(), ends));
    }
    found.sort();
    Ok(found)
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
            let made = atomos_cryptography::wireguard::Pair::made(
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
/// and knows, its own signing key it verifies its snapshots by, and the
/// project's backup key it deposits its pools' keys to (Q-397); and each
/// pulled machine's host and fetching keys its hub knows and admits.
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
        backed.deposit = Some(public_half(
            display,
            keys,
            atomos_vault::deposit::ENTRY,
            KeyKind::BackupKey,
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
/// the machine does not have, of one that holds no dataset a restore puts
/// back (REQ-BACKUP-162) or of a machine no hub backs up, and two of one
/// pool, each refused, naming the file and the command that writes it.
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
    // Of a machine a hub backs up, an order of a pool a restore puts nothing
    // back of: refused, as `atomos restore` refuses to write one.
    let pulled = config
        .backup
        .as_ref()
        .is_some_and(|backed| backed.to.is_some());
    if let Some(pool) = orders
        .iter()
        .map(Order::pool)
        .find(|pool| pulled && config.restored(pool).is_empty())
    {
        anyhow::bail!(
            "{} orders a restore of the pool {pool}, which holds no dataset a restore puts back: \
             each of its datasets is opened by the early key, and a restore puts back the \
             datasets of a pool's own key alone (REQ-BACKUP-162); `atomos restore` orders one of \
             a pool that holds one",
            file.display()
        );
    }
    match config.backup.as_mut() {
        Some(backed) if backed.to.is_some() => {
            backed.orders = orders;
            Ok(())
        }
        _ if orders.is_empty() => Ok(()),
        _ => anyhow::bail!(
            "{} orders a restore of {display}, which no hub backs up: there is nothing to \
             restore it from",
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
                        "{} is not the one public SSH key the build writes: {}",
                        file.display(),
                        made_anew(entry)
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
        let made = atomos_build_signer::ssh::made(kind, "made for the run")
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
         where the build looks for it ({}), though the project's vault holds the key: {}",
        keys.iter()
            .map(|keys| keys.display().to_string())
            .collect::<Vec<_>>()
            .join(", "),
        made_anew(entry)
    )
}

/// How the public half of the backup's key `entry` is had again: an SSH
/// key's by `atomos key rotate backup`, which makes it anew; the project's
/// backup key's from the project's repository, where the build that made
/// the pair wrote it -- a pair made anew in its place would open nothing
/// deposited to it.
fn made_anew(entry: &str) -> String {
    if entry == atomos_vault::deposit::ENTRY {
        format!(
            "{} is put back from the project's repository, where the build that made the backup \
             key wrote it: no command makes the pair anew in its place, which would open nothing \
             deposited to it -- and the backups of a machine lost or installed anew open only \
             through what was deposited (Q-397; record 0096)",
            atomos_config::schema::backup::public_file(entry)
        )
    } else {
        format!("`atomos key rotate backup --of {entry}` makes it anew and writes it there")
    }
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

/// Of `places`, the machines `machines` names -- each, where it names any:
/// then a command about those machines alone, each judged by the facts it
/// is told of the others ([`Resolution::machine`]).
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
        .filter_map(|place| match place {
            Place::Machine {
                project,
                name,
                file,
                ..
            } if machines.contains(&name) => Some(Place::Machine {
                project,
                name,
                file,
                whole: false,
            }),
            _ => None,
        })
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
/// ([`recovery_warnings`]): what a thread a command started for a machine
/// found is handed to the command's ([`Reads`]).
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

/// What one thread's reads kept -- the texts read ([`as_read`]) and what
/// was found beside them ([`finished_beside`]) -- taken from the thread
/// that read them, to be handed to the thread that started it: a project's
/// machines are read and built on threads of their own
/// ([`crate::together`]), and their refusals are shown and their reminders
/// said on the command's.
#[derive(Default)]
pub(crate) struct Reads {
    read: std::collections::BTreeMap<String, String>,
    noted: Noted,
}

impl Reads {
    /// Everything this thread's reads kept, taken from it.
    pub(crate) fn taken() -> Self {
        Self {
            read: READ.with_borrow_mut(std::mem::take),
            noted: NOTED.with_borrow_mut(std::mem::take),
        }
    }

    /// Handed to this thread: kept as if it had read them itself, a text it
    /// read of the same file replaced by this, the later read.
    pub(crate) fn handed_in(self) {
        READ.with_borrow_mut(|read| read.extend(self.read));
        NOTED.with_borrow_mut(|noted| {
            noted.finished.extend(self.noted.finished);
            noted.foreign.extend(self.noted.foreign);
        });
    }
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
    commands: Commands,
) -> Result<atomos_engine::variables::Resolved, Error> {
    let declared = atomos_config::schema::variables::declared(display, source)?;
    let recorded = Taken::for_file(named);
    let taking = recorded.as_ref().map(|(variables, whole)| {
        if *whole {
            atomos_engine::variables::Taking::Whole(variables)
        } else {
            atomos_engine::variables::Taking::Commands(variables)
        }
    });
    // No context of its own: the error starts with the file, line and column
    // of the variable, and says which variable and what it was doing.
    Ok(atomos_engine::variables::resolve(
        display,
        &declared,
        crate::program::directory_of(path),
        taking,
        commands,
    )?)
}

/// That each of `every` -- a variable a file was read with, and the file as
/// the command names it -- holds a value: a command's its reading did not
/// run (R139-7) refused, naming the variable and the command that runs it.
/// The one check of it, at a build's door and at a raise's: a stand-in is
/// never built into an image.
///
/// # Errors
///
/// The first variable whose command was not run.
pub(crate) fn valued<'a>(
    every: impl IntoIterator<Item = (&'a str, &'a atomos_engine::variables::Filled)>,
) -> Result<(), Error> {
    for (display, filled) in every {
        if filled.had == atomos_engine::variables::Had::NotRun {
            anyhow::bail!(
                "{display}: the variable {:?} is {}, and nothing is built of a value not had: \
                 `atomos build` runs {}, and builds the machine with what it prints",
                filled.name,
                atomos_engine::variables::NOT_RUN,
                filled.from
            );
        }
    }
    Ok(())
}

/// Every variable each file of the project of `places` was read with, with
/// the file as the command names it: the project's own first.
///
/// # Errors
///
/// A machine's file that does not read.
pub(crate) fn filled_of(
    places: &[Place],
) -> Result<Vec<(&str, &atomos_engine::variables::Filled)>, Error> {
    let Some(Place::Machine { project, .. }) = places.first() else {
        return Ok(Vec::new());
    };
    let written = project.written()?;
    Ok(project
        .variables
        .how
        .iter()
        .map(|filled| (project.display.as_str(), filled))
        .chain(written.files.iter().flat_map(|file| {
            file.variables
                .iter()
                .flat_map(|variables| &variables.how)
                .map(|filled| (file.display.as_str(), filled))
        }))
        .collect())
}

/// The record a build from one takes its variables from (Q-328), for the
/// whole invocation once [`located_from`] found the project: every file of
/// it resolved after -- by the build, by what the project derives, by what
/// its test reads -- takes its variables as the record names them, a
/// command's not run and a file's held to its digest -- or, for a raise of
/// the lock list ([`taking_commands`]), a command's value alone. Of the
/// process, one record a project, as an invocation is one build from one
/// record (`--from-record` names one machine), one raise, or one image
/// installed or published; a file of another project, or of none, takes
/// nothing of it -- the tests of one process read many projects.
static TAKEN: Mutex<Vec<Taken>> = Mutex::new(Vec::new());

/// What [`TAKEN`] holds.
struct Taken {
    /// The project's file, as the command found it.
    project: PathBuf,
    /// Every variable the record names, with the file that declares it.
    variables: Vec<atomos_engine::manifest::Variable>,
    /// Whether every variable is taken as the record names it -- a build
    /// from it -- or a command's value alone, a raise's.
    whole: bool,
}

impl Taken {
    /// Every record taken in the invocation ([`TAKEN`]).
    fn all() -> std::sync::MutexGuard<'static, Vec<Self>> {
        TAKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Kept for the invocation ([`TAKEN`]) -- where the same record is
    /// taken for its project already, as it is.
    ///
    /// # Errors
    ///
    /// Another record taken for its project already ([`ONE_RECORD`]).
    fn kept(self) -> Result<(), Error> {
        let mut all = Self::all();
        match all.iter().find(|one| one.is_of(&self.project)) {
            Some(one) => anyhow::ensure!(
                one.variables == self.variables && one.whole == self.whole,
                ONE_RECORD
            ),
            None => all.push(self),
        }
        Ok(())
    }

    /// Whether it is the record of the project whose file is `project`: the
    /// project's file with every link followed, as the cache names it, one
    /// project wherever it is named from.
    fn is_of(&self, project: &Path) -> bool {
        project_named(project) == project_named(&self.project)
    }

    /// Whether a record is taken for the project whose file is `project`.
    fn any_of(project: &Path) -> bool {
        Self::all().iter().any(|one| one.is_of(project))
    }

    /// The variables the record names of the file `named` -- the project's
    /// file, and the file as the project names it ([`Resolution::recorded`])
    /// -- its own, and none of another file's of one name: none of a file of
    /// no project's or of another project's, which the record names none of.
    fn of(&self, named: Option<(&Path, &str)>) -> Vec<atomos_engine::manifest::Variable> {
        let Some((_, file)) = named.filter(|(project, _)| self.is_of(project)) else {
            return Vec::new();
        };
        self.variables
            .iter()
            .filter(|variable| variable.file == file)
            .cloned()
            .collect()
    }

    /// What the record taken for the project of the file `named` names of
    /// it ([`Taken::of`]), and whether every variable is taken as it names
    /// it: none of a file of no project's, or of a project no record is
    /// taken for.
    fn for_file(
        named: Option<(&Path, &str)>,
    ) -> Option<(Vec<atomos_engine::manifest::Variable>, bool)> {
        let (project, _) = named?;
        Self::all()
            .iter()
            .find(|one| one.is_of(project))
            .map(|one| (one.of(named), one.whole))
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
            let context = above.join(": ");
            for diagnostic in &diagnostics {
                output.diagnostic(
                    diagnostic.entry,
                    &diagnostic.rendered(&source).within(&context),
                );
            }
            for entry in refused.named() {
                output.named(entry);
            }
            output.error(&counted(diagnostics.len()));
            return;
        }
        if let Some(held) = cause.downcast_ref::<atomos_hardware::judged::Unmet>()
            && let Some(diagnostic) = crate::doctor::unacknowledged(held)
        {
            output.diagnostic(
                &atomos_config::warnings::FINDING_NOT_ACKNOWLEDGED,
                &diagnostic.within(&above.join(": ")),
            );
            output.error(&counted(1));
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
mod tests;
