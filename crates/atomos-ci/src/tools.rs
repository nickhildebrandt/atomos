// SPDX-License-Identifier: Apache-2.0

//! What a machine needs to develop and test atomos, and to make a release
//! in a role, in one list, `ci/tools.tsv`: every Debian package, every
//! program installed by cargo or a script of the repository's own, every
//! device and every setting, and for a host's role every job of systemd,
//! every program of the workspace and every file placed by hand, each with
//! the stages or roles that need it and why (the owner, 2026-12-20;
//! decision 0200).
//!
//! Three things are made of the one list:
//!
//! - **the preflight**: before a run starts any job, every row its stages
//!   need is looked at, and a run that lacks one stops at once, naming
//!   each missing row and how to have it -- never a tool found missing
//!   halfway through a run ([`missing`]); a row a role alone needs is no
//!   stage's, and never looked at by a run;
//! - **the setup**, `cargo xtask setup`: what is missing installed, the
//!   packages, Vale, the devices' access and the settings by
//!   `ci/host-setup.sh` as root -- the one part that needs it -- the cargo
//!   programs as the person, at the versions the list pins, and a role's
//!   jobs and programs from the checkout, built as the person and
//!   installed as root through `sudo` ([`setup`], its programs
//!   [`steps`]);
//! - **the page**, `docs/host-tools.md`, written from it ([`page`]).
//!
//! A row is five fields, tab-separated: its kind, its name, its version or
//! `-`, its scope -- what needs it, comma-separated: stage names, `all`,
//! `compile` for every stage that compiles, `workspace` for those that
//! compile every crate, the atomos Desktop's among them, `tests` for the
//! stages that run the tests of crates, and the roles of a host,
//! `release-build`, `release-sign` and `release-publish` ([`Role`]) -- and
//! why.
//!
//! A role is a host's part in making a release (decision 0115 as amended
//! 2026-12-26; archreview-r22 R22-12), bound to a host by one command
//! there, `cargo xtask setup --for <role>`, so that it moves to another
//! host so. Set up for a role, a host has the rows that name the role and
//! those of every stage the role runs: the publishing builder,
//! `release-build`, runs stage 3, so it has every row of the release tier's
//! stages -- what the release links among them -- and its own; the
//! publisher, `release-publish`, has its own rows alone, none yet. The
//! signer's host, `release-sign`, builds nothing and runs nothing of the
//! driver, so no setup is for it ([`Error::Unbuilt`]): its rows say what
//! it holds, its programs are built on the publishing builder, and its
//! owner lays them there by hand.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_debian::status;
use atomos_output::Output;

use crate::model::{Role, Stage};
use crate::process::Program;

/// The list, from the repository's root.
pub const LIST: &str = "ci/tools.tsv";

/// The script that installs what needs root.
pub const HOST_SETUP: &str = "ci/host-setup.sh";

/// The page written from the list, from the repository's root.
pub const PAGE: &str = "docs/host-tools.md";

/// The directory of the jobs a host's systemd runs a role by, from the
/// repository's root: a `job` row's name is its path beneath it.
pub const JOBS: &str = "ci/jobs";

/// Where cargo builds the workspace's programs a role runs, from the
/// repository's root.
pub const BUILT: &str = "target/release";

/// Where a program of the workspace a role runs is installed, from the
/// machine's root: the programs of the machine's own, never a person's
/// (FHS 3.0, 4.9).
pub const LIBEXEC: &str = "usr/local/libexec/atomos";

/// How a file placed by hand is had: the owner's or the coordinator's
/// steps, written in the release's documentation.
pub const PLACED_BY_HAND: &str =
    "placed by hand: docs/releases.md, \"Setting up the release hosts\"";

/// What a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A Debian package, installed by `ci/host-setup.sh`.
    Package,
    /// A program cargo installs, at the version pinned.
    Cargo,
    /// A program a script of the repository installs, at the version
    /// pinned: Vale.
    Program,
    /// A device the person must be able to read and write.
    Device,
    /// A setting of the machine `ci/host-setup.sh` makes.
    Setting,
    /// A file of `ci/jobs/` the host's systemd runs a role by, named by
    /// its path beneath it ([`Job`]), installed as root where [`Job`]
    /// says.
    Job,
    /// A program of the workspace a role runs, named as its crate is,
    /// built as the person and installed as root to [`LIBEXEC`].
    Own,
    /// A file the owner or the coordinator places by hand, by its absolute
    /// path, which no setup can give: a key, or where a host is reached.
    Placed,
}

impl Kind {
    /// Every kind, in the order the page lists them.
    pub const ALL: [Self; 8] = [
        Self::Package,
        Self::Cargo,
        Self::Program,
        Self::Device,
        Self::Setting,
        Self::Job,
        Self::Own,
        Self::Placed,
    ];

    /// The word the kind is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Cargo => "cargo",
            Self::Program => "program",
            Self::Device => "device",
            Self::Setting => "setting",
            Self::Job => "job",
            Self::Own => "own",
            Self::Placed => "placed",
        }
    }

    /// Whether `ci/host-setup.sh` sets a row of the kind up: what it is
    /// handed the names of.
    fn by_host_setup(self) -> bool {
        matches!(
            self,
            Self::Package | Self::Program | Self::Device | Self::Setting
        )
    }

    /// Whether only the machine, or a person by hand, can give a row of
    /// the kind: what a setup says, and installs nothing for.
    fn offered(self) -> bool {
        matches!(self, Self::Device | Self::Placed)
    }
}

/// What a job of `ci/jobs/` is to the host, by its name: where it is
/// installed, and what is done once it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// A unit started by another or by hand: `<name>.service`.
    Service,
    /// A unit that starts another, `<name>.path` or `<name>.timer`:
    /// enabled and started once installed.
    Trigger,
    /// An account's declaration, `sysusers.d/<name>.conf` (`sysusers.d(5)`):
    /// the accounts made once installed.
    Accounts,
    /// A directory's declaration, `tmpfiles.d/<name>.conf` (`tmpfiles.d(5)`):
    /// made once installed.
    Directories,
    /// A part of the SSH server's configuration, `sshd_config.d/<name>.conf`
    /// (`sshd_config(5)`): checked, and the server reloaded, once installed.
    Ssh,
}

impl Job {
    /// The job `name` names, and where it is installed from the machine's
    /// root; none for a name of no job: a unit's name has no `/`, and
    /// another's is one `.conf` file beneath its directory, the one suffix
    /// `systemd-sysusers`, `systemd-tmpfiles` and the SSH server's
    /// `Include sshd_config.d/*.conf` read.
    #[must_use]
    pub fn of(name: &str) -> Option<(Self, PathBuf)> {
        let (job, directory, file_name) = match name.split_once('/') {
            None => match name.rsplit_once('.') {
                Some((_, "service")) => (Self::Service, "etc/systemd/system", name),
                Some((_, "path" | "timer")) => (Self::Trigger, "etc/systemd/system", name),
                _ => return None,
            },
            Some(("sysusers.d", rest)) => (Self::Accounts, "etc/sysusers.d", rest),
            Some(("tmpfiles.d", rest)) => (Self::Directories, "etc/tmpfiles.d", rest),
            Some(("sshd_config.d", rest)) => (Self::Ssh, "etc/ssh/sshd_config.d", rest),
            _ => return None,
        };
        let (stem, extension) = file_name.rsplit_once('.')?;
        let plain = !stem.is_empty() && !stem.starts_with('.') && !file_name.contains('/');
        let read = matches!(job, Self::Service | Self::Trigger) || extension == "conf";
        (plain && read).then(|| (job, Path::new(directory).join(file_name)))
    }
}

/// The settings `ci/host-setup.sh` makes, by the names the list gives them.
pub const SETTINGS: [&str; 2] = ["subordinate-ids", "perf-events"];

/// The packages whose program a test starts inside a root of its own,
/// which holds no library, each with that program: installed, the program
/// must be linked statically. Debian's `busybox` is linked dynamically and
/// replaces `busybox-static`'s program; the sandbox's and the policy's
/// tests then cannot start it.
pub const STATICALLY_LINKED: [(&str, &str); 1] = [("busybox-static", "/usr/bin/busybox")];

/// The cargo packages whose program is named otherwise, each with that
/// program: `cargo install bindgen-cli` installs `bindgen`.
pub const PROGRAMS: [(&str, &str); 1] = [("bindgen-cli", "bindgen")];

/// How a program is linked, as its ELF header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linked {
    /// No program interpreter asked for: it runs with no library.
    Statically,
    /// A program interpreter asked for (`PT_INTERP`): the dynamic loader and
    /// the libraries it loads must be there.
    Dynamically,
    /// No 64-bit little-endian ELF program, or none at all.
    Unknown,
}

/// How the ELF program `program` is linked: whether one of its program
/// headers is `PT_INTERP`. Only the 64-bit little-endian form is read, the
/// form of the machines the CI runs on.
#[must_use]
pub fn linking(program: &[u8]) -> Linked {
    /// `PT_INTERP`, as elf(5) numbers it.
    const INTERPRETER: u32 = 3;
    let number = |at: usize, width: usize| -> Option<u64> {
        let bytes = program.get(at..at.checked_add(width)?)?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, byte| (value << 8) | u64::from(*byte)),
        )
    };
    let headers = || -> Option<bool> {
        // The magic, the 64-bit class and little-endian data.
        if program.get(..6)? != b"\x7fELF\x02\x01" {
            return None;
        }
        let offset = usize::try_from(number(0x20, 8)?).ok()?;
        let size = usize::try_from(number(0x36, 2)?).ok()?;
        let count = usize::try_from(number(0x38, 2)?).ok()?;
        let mut interpreted = false;
        for index in 0..count {
            let at = offset.checked_add(index.checked_mul(size)?)?;
            interpreted |= number(at, 4)? == u64::from(INTERPRETER);
        }
        Some(interpreted)
    };
    match headers() {
        Some(true) => Linked::Dynamically,
        Some(false) => Linked::Statically,
        None => Linked::Unknown,
    }
}

/// A row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// What it is.
    pub kind: Kind,
    /// Its name: a package's, a program's, a device's path, a setting's, a
    /// job's path beneath `ci/jobs/`, a placed file's path.
    pub name: String,
    /// The version pinned, where one is.
    pub version: Option<String>,
    /// The stages that need it, in the pipeline's order.
    pub stages: Vec<Stage>,
    /// The roles that name it, a host of which has it beside the rows of
    /// the stages it runs.
    pub roles: Vec<Role>,
    /// Its scope as the list writes it.
    pub written: String,
    /// Why it is needed.
    pub why: String,
}

impl Tool {
    /// The program the row is looked for as along `PATH`: a cargo
    /// package's program where [`PROGRAMS`] names it otherwise, or the
    /// row's name.
    #[must_use]
    pub fn program(&self) -> &str {
        PROGRAMS
            .iter()
            .find(|(package, _)| self.kind == Kind::Cargo && *package == self.name)
            .map_or(self.name.as_str(), |(_, program)| program)
    }

    /// How a person has it.
    #[must_use]
    pub fn install(&self) -> String {
        match self.kind {
            Kind::Cargo => format!(
                "cargo install --locked {} --version {}",
                self.name,
                self.version.as_deref().unwrap_or_default()
            ),
            Kind::Package | Kind::Program | Kind::Setting => format!("sudo bash {HOST_SETUP}"),
            Kind::Device => "the machine has to offer it: no setup can".to_owned(),
            Kind::Job => format!(
                "cargo xtask setup, which installs {JOBS}/{} as root",
                self.name
            ),
            Kind::Own => format!(
                "cargo xtask setup, which builds it and installs it as /{LIBEXEC}/{} as root",
                self.name
            ),
            Kind::Placed => PLACED_BY_HAND.to_owned(),
        }
    }

    /// Whether a setup or a run for `scope` needs it: a stage of the scope
    /// needs it, or the scope's role names it.
    #[must_use]
    pub fn needed_by(&self, scope: &Scope) -> bool {
        self.stages.iter().any(|stage| scope.stages.contains(stage))
            || self.roles.iter().any(|role| scope.roles.contains(role))
    }
}

/// What a setup or a run is for: the stages it runs, and the roles of the
/// host it sets up.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scope {
    /// The stages, in the pipeline's order, each once: for a role, every
    /// stage it runs too.
    pub stages: Vec<Stage>,
    /// The roles, each once.
    pub roles: Vec<Role>,
}

impl Scope {
    /// The stages `stages` and no role: a run's, and a setup's where
    /// `--for` names nothing.
    #[must_use]
    pub fn of(stages: &[Stage]) -> Self {
        Self {
            stages: stages.to_vec(),
            roles: Vec::new(),
        }
    }

    /// Whether it names nothing to set up for.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stages.is_empty() && self.roles.is_empty()
    }
}

/// A word of a scope that names no stage, group or role.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "unknown stage, group or role: {word} (a stage, all, compile, workspace, tests, \
     release-build, release-sign or release-publish)"
)]
pub struct Unscoped {
    /// The word.
    pub word: String,
}

/// A list out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{LIST}, line {line}: {why}")]
pub struct Malformed {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

/// `stages` by their words, as a sentence lists them: `a, b and c`.
fn words(stages: &[Stage]) -> String {
    let words: Vec<&str> = stages.iter().map(|stage| stage.word()).collect();
    match words.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => words.concat(),
    }
}

/// The stages of a group the list names.
fn group(word: &str) -> Option<Vec<Stage>> {
    match word {
        "all" => Some(Stage::ALL.to_vec()),
        "compile" => Some(
            Stage::ALL
                .into_iter()
                .filter(|stage| stage.compiles())
                .collect(),
        ),
        // The stages that compile every crate of the workspace, the
        // Desktop's apps among them; `contract` compiles the command line's
        // tests alone, and the release stages the programs a release ships.
        "workspace" => Some(vec![
            Stage::Clippy,
            Stage::Docbuild,
            Stage::Replay,
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Fuzz,
            Stage::Mutation,
        ]),
        // The stages that run the crates' tests, the oracles among them:
        // the flakes stage runs them in rounds, and the mutation stage once
        // on the unchanged workspace -- cargo-mutants' baseline, which
        // fails every mutant of the run where one test fails -- and again
        // for every mutant.
        "tests" => Some(vec![
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Mutation,
        ]),
        _ => None,
    }
}

/// What `words` name, comma-separated, each a stage, a group of the list
/// (`all`, `compile`, `workspace`, `tests`) or a role, as written: the
/// stages in the pipeline's order and the roles, each once.
fn named(words: &str) -> Result<Scope, Unscoped> {
    let mut stages: Vec<Stage> = Vec::new();
    let mut roles: Vec<Role> = Vec::new();
    for word in words.split(',') {
        if let Some(group) = group(word) {
            stages.extend(group);
        } else if let Ok(role) = word.parse::<Role>() {
            roles.push(role);
        } else {
            stages.push(word.parse::<Stage>().map_err(|_| Unscoped {
                word: word.to_owned(),
            })?);
        }
    }
    Ok(Scope {
        stages: Stage::ALL
            .into_iter()
            .filter(|stage| stages.contains(stage))
            .collect(),
        roles: Role::ALL
            .into_iter()
            .filter(|role| roles.contains(role))
            .collect(),
    })
}

/// What `setup --for` sets up for, from `words`, comma-separated, each a
/// stage, a group of the list (`all`, `compile`, `workspace`, `tests`) or
/// a role: the stages named, and those every role named runs, in the
/// pipeline's order, and the roles, each once.
///
/// # Errors
///
/// A word that names none of them.
pub fn scope(words: &str) -> Result<Scope, Unscoped> {
    let mut scope = named(words)?;
    let run: Vec<Stage> = scope.roles.iter().flat_map(|role| role.stages()).collect();
    scope.stages = Stage::ALL
        .into_iter()
        .filter(|stage| scope.stages.contains(stage) || run.contains(stage))
        .collect();
    Ok(scope)
}

/// Whether `name` names a program of the workspace by its crate's name:
/// lower-case letters, digits and hyphens.
fn program_name(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `name` is an absolute path of plain names, each written once
/// between single slashes, none empty, `.` or `..`.
fn absolute(name: &str) -> bool {
    name.strip_prefix('/').is_some_and(|rest| {
        rest.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    })
}

/// The list's text read: its rows, in order. A line that starts with `#`
/// and an empty line are no row.
///
/// # Errors
///
/// A row out of the form: not five fields, an unknown kind, stage, group,
/// role or setting, a cargo program or a program without a version, a job
/// that is none, a program of the workspace or a placed file not named as
/// one, a name twice.
pub fn read(text: &str) -> Result<Vec<Tool>, Malformed> {
    let mut tools: Vec<Tool> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let wrong = |why: String| Malformed {
            line: index + 1,
            why,
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [kind, name, version, scope, why] = fields.as_slice() else {
            return Err(wrong(format!(
                "{} fields, where a row has five",
                fields.len()
            )));
        };
        let kind = Kind::ALL
            .into_iter()
            .find(|known| known.word() == *kind)
            .ok_or_else(|| wrong(format!("unknown kind {kind:?}")))?;
        if name.is_empty() || why.is_empty() {
            return Err(wrong("a row names what it is and why".to_owned()));
        }
        let version = (*version != "-").then(|| (*version).to_owned());
        if matches!(kind, Kind::Cargo | Kind::Program) != version.is_some() {
            return Err(wrong(format!(
                "a {} row names {}",
                kind.word(),
                if version.is_some() {
                    "no version, but -"
                } else {
                    "its version"
                }
            )));
        }
        let misnamed = match kind {
            Kind::Setting => {
                (!SETTINGS.contains(name)).then(|| format!("unknown setting {name:?}"))
            }
            Kind::Job => Job::of(name).is_none().then(|| {
                format!(
                    "{name:?} is no job of {JOBS}: a unit (.service, .path, .timer), or a .conf file \
                     of sysusers.d/, tmpfiles.d/ or sshd_config.d/"
                )
            }),
            Kind::Own => (!program_name(name)).then(|| {
                format!(
                    "{name:?} is no program of the workspace: its crate's name, lower-case \
                     letters, digits and hyphens"
                )
            }),
            Kind::Placed => {
                (!absolute(name)).then(|| format!("{name:?} is no absolute path of plain names"))
            }
            Kind::Package | Kind::Cargo | Kind::Program | Kind::Device => None,
        };
        if let Some(why) = misnamed {
            return Err(wrong(why));
        }
        let needed = named(scope).map_err(|error| wrong(atomos_error::said(&error)))?;
        if tools
            .iter()
            .any(|tool| tool.kind == kind && tool.name == *name)
        {
            return Err(wrong(format!("{} {name} is listed twice", kind.word())));
        }
        tools.push(Tool {
            kind,
            name: (*name).to_owned(),
            version,
            stages: needed.stages,
            roles: needed.roles,
            written: (*scope).to_owned(),
            why: (*why).to_owned(),
        });
    }
    Ok(tools)
}

/// Why the list could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It is out of its form.
    #[error(transparent)]
    Malformed(#[from] Malformed),
    /// A program the setup runs is not on the machine.
    #[error("{program}, which the setup runs, is not found along PATH")]
    Uninstalled {
        /// Its name.
        program: &'static str,
    },
    /// A program the setup runs could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
    /// A role whose host the driver sets up nowhere: the signer's host,
    /// which builds nothing and runs nothing of the driver.
    #[error(
        "no setup is for {}: its host builds nothing and runs nothing of the driver; its programs are built on the publishing builder (`--for release-build`) and the owner lays its rows there by hand (docs/releases.md, \"Setting up the release hosts\")",
        role.word()
    )]
    Unbuilt {
        /// The role.
        role: Role,
    },
}

/// The list in `path`, read.
///
/// # Errors
///
/// It could not be read, or is out of its form.
pub fn read_file(path: &Path) -> Result<Vec<Tool>, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    Ok(read(&text)?)
}

/// What the machine has, as the preflight looks at it.
#[derive(Debug, Clone, Default)]
pub struct Host {
    /// The Debian packages installed, as dpkg's status says them.
    pub packages: BTreeSet<String>,
    /// Why dpkg's status does not read, where it does not.
    pub unread: Option<status::Error>,
    /// The directories a program is found in, in order: `PATH`.
    pub path: Vec<PathBuf>,
    /// The person's name.
    pub user: String,
    /// `/etc/subuid` and `/etc/subgid`.
    pub subordinate: (String, String),
    /// `/proc/sys/kernel/perf_event_paranoid`.
    pub perf: Option<i32>,
    /// How each program of [`STATICALLY_LINKED`] is linked.
    pub linked: BTreeMap<PathBuf, Linked>,
    /// The directory a role's jobs, programs and placed files are looked
    /// for and installed beneath: `/`, the machine's own root.
    pub root: PathBuf,
    /// The user ID a file placed by hand belongs to: the superuser's, 0.
    pub superuser: u32,
}

impl Host {
    /// This machine, as its files say it.
    #[must_use]
    pub fn this() -> Self {
        Self::read(&|path| std::fs::read(path).unwrap_or_default(), &|name| {
            std::env::var_os(name)
        })
    }

    /// The machine whose files `read` gives and whose environment
    /// `variable` does.
    #[must_use]
    pub fn read(
        read: &dyn Fn(&str) -> Vec<u8>,
        variable: &dyn Fn(&str) -> Option<OsString>,
    ) -> Self {
        let text = |path: &str| String::from_utf8_lossy(&read(path)).into_owned();
        let (packages, unread) = match installed(&text(status::PATH)) {
            Ok(packages) => (packages, None),
            Err(why) => (BTreeSet::new(), Some(why)),
        };
        Self {
            packages,
            unread,
            path: variable("PATH")
                .map_or_else(Vec::new, |path| std::env::split_paths(&path).collect()),
            user: variable("USER")
                .or_else(|| variable("LOGNAME"))
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            subordinate: (text("/etc/subuid"), text("/etc/subgid")),
            perf: text("/proc/sys/kernel/perf_event_paranoid")
                .trim()
                .parse()
                .ok(),
            linked: STATICALLY_LINKED
                .iter()
                .map(|(_, program)| (PathBuf::from(program), linking(&read(program))))
                .collect(),
            root: PathBuf::from("/"),
            superuser: 0,
        }
    }

    /// Where `program` is along the path.
    #[must_use]
    pub fn find(&self, program: &str) -> Option<PathBuf> {
        self.path
            .iter()
            .map(|directory| directory.join(program))
            .find(|candidate| candidate.is_file())
    }
}

/// The packages dpkg's status file says are installed and settled
/// ([`status::Status::settled`]): one on hold as much as any other, as
/// atomos-debian reads the file (decision 0273).
///
/// # Errors
///
/// [`status::Error`], for a status file that does not read.
pub fn installed(text: &str) -> Result<BTreeSet<String>, status::Error> {
    Ok(status::read(text)?
        .into_iter()
        .filter(|package| package.status.settled())
        .map(|package| package.name.to_owned())
        .collect())
}

/// A row the machine lacks, and what it found instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The row.
    pub tool: Tool,
    /// What the machine has instead.
    pub found: String,
}

/// Every row of `tools` `scope` needs that `host` lacks, in the list's
/// order, a job and a program of the workspace compared with the checkout
/// at `checkout`: a program's version is asked of the program, all at once.
#[must_use]
pub fn lacking(checkout: &Path, tools: &[Tool], scope: &Scope, host: &Host) -> Vec<Missing> {
    let needed: Vec<&Tool> = tools.iter().filter(|tool| tool.needed_by(scope)).collect();
    // Each looked at on a thread of its own, a program's `--version` beside
    // the others'; a look that panicked panics the preflight with it.
    let mut looked: Vec<Option<String>> = vec![None; needed.len()];
    std::thread::scope(|threads| {
        for (found, tool) in looked.iter_mut().zip(&needed) {
            threads.spawn(move || *found = lacks(checkout, tool, host));
        }
    });
    needed
        .into_iter()
        .zip(looked)
        .filter_map(|(tool, found)| {
            found.map(|found| Missing {
                tool: tool.clone(),
                found,
            })
        })
        .collect()
}

/// What the machine has at `installed` instead of the bytes of `wanted`,
/// where it is not they.
fn unlike(wanted: &Path, installed: &Path) -> Option<String> {
    let wanted_bytes = match std::fs::read(wanted) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Some(format!(
                "{} does not read: {}",
                wanted.display(),
                atomos_error::said(&error)
            ));
        }
    };
    match std::fs::read(installed) {
        Ok(bytes) if bytes == wanted_bytes => None,
        Ok(_) => Some(format!(
            "{} is not the bytes of {}",
            installed.display(),
            wanted.display()
        )),
        Err(error) => Some(format!(
            "{} does not read: {}",
            installed.display(),
            atomos_error::said(&error)
        )),
    }
}

/// What the machine has at `path` instead of a file placed by hand that
/// `superuser` owns and no one else may write -- a key, `key`, that no one
/// else may read either -- where it is not one: a file another may write
/// could give the transport another key or another host.
fn unplaced(path: &Path, key: bool, superuser: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let found = match std::fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(error) => {
            return Some(format!(
                "not to be looked at: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let mode = found.mode() & 0o7777;
    if !found.file_type().is_file() {
        Some("no regular file".to_owned())
    } else if found.uid() != superuser {
        Some(format!("owned by user {}, not by root", found.uid()))
    } else if key && mode & 0o077 != 0 {
        Some(format!(
            "of mode {mode:04o}: a key is root's alone, 0600, never the group's or others'"
        ))
    } else if mode & 0o022 != 0 {
        Some(format!(
            "of mode {mode:04o}: a file placed by hand is written by root alone, 0644 at most"
        ))
    } else {
        None
    }
}

/// Where the unit `file`, installed, is not enabled on `host`: the link
/// `systemctl enable` makes for it in the `.wants` directory of each
/// target its `WantedBy=` names (`systemd.unit(5)`, "\[Install\] Section
/// Options") missing.
fn unenabled(file: &Path, host: &Host) -> Option<String> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let name = file.file_name()?;
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("WantedBy="))
        .flat_map(str::split_whitespace)
        .map(|target| {
            host.root
                .join("etc/systemd/system")
                .join(format!("{target}.wants"))
                .join(name)
        })
        .find(|link| std::fs::symlink_metadata(link).is_err())
        .map(|link| format!("not enabled: {} is not there", link.display()))
}

/// What `host` has instead of the program `tool` at its version, a cargo
/// program's or a script's, where it lacks it.
fn misversioned(tool: &Tool, host: &Host) -> Option<String> {
    let Some(program) = host.find(tool.program()) else {
        return Some("not found along PATH".to_owned());
    };
    let version = tool.version.as_deref().unwrap_or_default();
    // A cargo subcommand is asked as cargo starts it, its subcommand's name
    // first and `CARGO` set: each reads its arguments so, and only so --
    // cargo-llvm-cov refuses `--version` alone, and cargo-machete, `CARGO`
    // set, takes the first for the name. A program of its own, `bindgen`,
    // is asked `--version` alone, and would take a first word for a header
    // to read.
    let asked = match tool.program().strip_prefix("cargo-") {
        Some(subcommand) if tool.kind == Kind::Cargo => vec![subcommand, "--version"],
        _ => vec!["--version"],
    };
    let said = Program::new(&program)
        .args(asked)
        .env("CARGO", "cargo")
        .output(Duration::from_secs(30))
        .map(|said| String::from_utf8_lossy(&said.output).trim().to_owned());
    match said {
        Ok(said) if said.split_whitespace().any(|word| word == version) => None,
        Ok(said) => Some(format!(
            "{} says {said:?}, not {version}",
            program.display()
        )),
        Err(error) => Some(atomos_error::said(&error)),
    }
}

/// What `host` has instead of `tool`, where it lacks it, a job and a
/// program of the workspace compared with the checkout at `checkout`.
fn lacks(checkout: &Path, tool: &Tool, host: &Host) -> Option<String> {
    match tool.kind {
        Kind::Job => match Job::of(&tool.name) {
            Some((job, installed)) => {
                let file = checkout.join(JOBS).join(&tool.name);
                unlike(&file, &host.root.join(installed)).or_else(|| {
                    (job == Job::Trigger)
                        .then(|| unenabled(&file, host))
                        .flatten()
                })
            }
            None => Some(format!("{} is no job of {JOBS}", tool.name)),
        },
        Kind::Own => unlike(
            &checkout.join(BUILT).join(&tool.name),
            &host.root.join(LIBEXEC).join(&tool.name),
        ),
        Kind::Placed => unplaced(
            &host
                .root
                .join(tool.name.strip_prefix('/').unwrap_or(&tool.name)),
            tool.name.ends_with("-key"),
            host.superuser,
        ),
        Kind::Package => {
            if let Some(error) = &host.unread {
                return Some(format!(
                    "dpkg's status does not read: {}",
                    atomos_error::said(error)
                ));
            }
            if !host.packages.contains(&tool.name) {
                return Some("not installed".to_owned());
            }
            let (_, program) = STATICALLY_LINKED
                .iter()
                .find(|(package, _)| *package == tool.name)?;
            match host.linked.get(Path::new(program)) {
                Some(Linked::Statically) => None,
                Some(Linked::Dynamically) => Some(format!(
                    "installed, and {program} is linked dynamically: a test starts it in a root that holds no library"
                )),
                _ => Some(format!(
                    "installed, and {program} is no 64-bit ELF program to be read"
                )),
            }
        }
        Kind::Cargo | Kind::Program => misversioned(tool, host),
        Kind::Device => {
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&tool.name);
            opened.err().map(|error| {
                format!(
                    "not to be opened for reading and writing: {}",
                    atomos_error::said(&error)
                )
            })
        }
        Kind::Setting => match tool.name.as_str() {
            "subordinate-ids" => {
                let mine = |table: &str| {
                    table
                        .lines()
                        .any(|line| line.split(':').next() == Some(host.user.as_str()))
                };
                (!(mine(&host.subordinate.0) && mine(&host.subordinate.1))).then(|| {
                    format!(
                        "no range of subordinate IDs for {:?} in /etc/subuid and /etc/subgid",
                        host.user
                    )
                })
            }
            _ => match host.perf {
                Some(level) if level <= 2 => None,
                level => Some(format!(
                    "perf_event_paranoid is {}, where a person's own processes are profiled at 2",
                    level.map_or_else(|| "unknown".to_owned(), |level| level.to_string())
                )),
            },
        },
    }
}

/// Every row of `tools` one of `stages` needs that this machine lacks, the
/// checkout at `checkout`'s: a row a role alone names is no stage's, and
/// never among them.
#[must_use]
pub fn missing(checkout: &Path, tools: &[Tool], stages: &[Stage]) -> Vec<Missing> {
    lacking(checkout, tools, &Scope::of(stages), &Host::this())
}

/// What a run lacking `missing` says, at once, before any job.
#[must_use]
pub fn said_missing(missing: &[Missing]) -> String {
    let mut said = listed(
        &format!(
            "this machine lacks {} thing(s) the run needs, so it starts no job:",
            missing.len()
        ),
        missing,
    );
    said.push_str(
        "\n`cargo xtask setup` installs what can be installed: as root only what needs it, through ci/host-setup.sh",
    );
    said
}

/// `heading`, and a line under it for each of `missing`: what it is, what
/// was found, how it is had, and the stages that need it.
fn listed(heading: &str, missing: &[Missing]) -> String {
    let mut said = heading.to_owned();
    for lacked in missing {
        let _ = write!(
            said,
            "\n  {} {}{}: {} -- {}; needed by {}",
            lacked.tool.kind.word(),
            lacked.tool.name,
            lacked
                .tool
                .version
                .as_deref()
                .map_or_else(String::new, |version| format!(" {version}")),
            lacked.found,
            lacked.tool.install(),
            lacked.tool.written,
        );
    }
    said
}

/// What `host` lacks of the rows of `tools` `scope` needs, parted into
/// what a setup can give it and what only the machine can offer or a
/// person place by hand.
fn parted(root: &Path, tools: &[Tool], scope: &Scope, host: &Host) -> (Vec<Missing>, Vec<Missing>) {
    lacking(root, tools, scope, host)
        .into_iter()
        .partition(|lacked| !lacked.tool.kind.offered())
}

/// The program that builds the workspace's programs `own` of the checkout
/// at `root` as the person, into the checkout's own [`BUILT`] whatever
/// `CARGO_TARGET_DIR` says -- the place they are installed from and
/// compared with -- where there is one to build: a setup runs it before it
/// looks, so that a program is compared as the checkout now builds it.
/// `cargo` is the one `host` finds along its `PATH`.
///
/// # Errors
///
/// `cargo` is not found.
pub fn build(root: &Path, host: &Host, own: &[&Tool]) -> Result<Option<Program>, Error> {
    if own.is_empty() {
        return Ok(None);
    }
    let cargo = host
        .find("cargo")
        .ok_or(Error::Uninstalled { program: "cargo" })?;
    Ok(Some(
        Program::new(cargo)
            .args(["build", "--release", "--locked", "--target-dir"])
            .arg(root.join("target"))
            .args(own.iter().flat_map(|tool| ["-p", tool.name.as_str()]))
            .current_dir(root),
    ))
}

/// The programs a setup of the checkout at `root` runs on `host` for what
/// it lacks, `lacked`, and what only the machine can offer, `offered`, in
/// order: `ci/host-setup.sh` as root, handed the names of the rows it sets
/// up and no others; the cargo programs, installed as the person; the
/// workspace's programs a role runs, built already ([`build`]), installed
/// as root; then the jobs (`jobs_installed`), `jobs` every job the scope
/// needs. `sudo` and `cargo` are the ones `host` finds along its `PATH`,
/// started by their whole path.
///
/// # Errors
///
/// `sudo` or `cargo` is not found where a program needs it.
pub fn steps(
    root: &Path,
    host: &Host,
    jobs: &[&Tool],
    lacked: &[Missing],
    offered: &[Missing],
) -> Result<Vec<Program>, Error> {
    let found = |program: &'static str| host.find(program).ok_or(Error::Uninstalled { program });
    let sudo = || found("sudo").map(Program::new);
    let of = |kind: Kind| {
        lacked
            .iter()
            .map(|lacked| &lacked.tool)
            .filter(move |tool| tool.kind == kind)
    };
    let mut steps: Vec<Program> = Vec::new();
    if lacked.iter().any(|lacked| lacked.tool.kind.by_host_setup()) {
        // The rows it sets up: what is lacking, and the devices, whose
        // access it gives where it can.
        let names = lacked
            .iter()
            .chain(offered)
            .filter(|lacked| lacked.tool.kind.by_host_setup())
            .map(|lacked| lacked.tool.name.as_str());
        steps.push(
            sudo()?
                .arg("bash")
                .arg(root.join(HOST_SETUP))
                .args(names)
                .current_dir(root),
        );
    }
    for tool in of(Kind::Cargo) {
        steps.push(
            Program::new(found("cargo")?)
                .args(["install", "--locked", &tool.name, "--version"])
                .arg(tool.version.as_deref().unwrap_or_default())
                .current_dir(root),
        );
    }
    // The programs first, which the jobs installed after them start.
    for tool in of(Kind::Own) {
        steps.push(
            sudo()?
                .args(["install", "-D", "-m", "0755", "-o", "root", "-g", "root"])
                .arg(root.join(BUILT).join(&tool.name))
                .arg(host.root.join(LIBEXEC).join(&tool.name)),
        );
    }
    let lacking_jobs: Vec<&Tool> = of(Kind::Job).collect();
    steps.extend(jobs_installed(root, host, jobs, &lacking_jobs, &sudo)?);
    Ok(steps)
}

/// The programs that install the jobs `lacked` of the checkout at `root`
/// on `host`, each by `sudo`, and then, where any is installed, for every
/// job of `jobs`, the scope's: make the accounts, then the directories,
/// which name them as owners; read systemd's units again; check the SSH
/// server's configuration, then reload the server; and enable and start
/// every `.path` and `.timer` unit. Each of those is done again on every
/// setup that installs a job, so that one a setup ran short of is done by
/// the next.
fn jobs_installed(
    root: &Path,
    host: &Host,
    jobs: &[&Tool],
    lacked: &[&Tool],
    sudo: &dyn Fn() -> Result<Program, Error>,
) -> Result<Vec<Program>, Error> {
    // A job's name is one `Job::of` reads: the list refuses any other.
    let mut steps = lacked
        .iter()
        .filter_map(|tool| Job::of(&tool.name).map(|(_, installed)| (tool, installed)))
        .map(|(tool, installed)| {
            Ok(sudo()?
                .args(["install", "-D", "-m", "0644", "-o", "root", "-g", "root"])
                .arg(root.join(JOBS).join(&tool.name))
                .arg(host.root.join(installed)))
        })
        .collect::<Result<Vec<Program>, Error>>()?;
    if steps.is_empty() {
        return Ok(steps);
    }
    let of_job = |wanted: &[Job]| -> Vec<(&Tool, PathBuf)> {
        jobs.iter()
            .filter_map(|tool| {
                Job::of(&tool.name)
                    .filter(|(job, _)| wanted.contains(job))
                    .map(|(_, installed)| (*tool, host.root.join(installed)))
            })
            .collect()
    };
    if !of_job(&[Job::Accounts]).is_empty() {
        steps.push(sudo()?.arg("systemd-sysusers"));
    }
    let directories = of_job(&[Job::Directories]);
    if !directories.is_empty() {
        steps.push(
            sudo()?
                .args(["systemd-tmpfiles", "--create"])
                .args(directories.iter().map(|(_, installed)| installed)),
        );
    }
    if !of_job(&[Job::Service, Job::Trigger]).is_empty() {
        steps.push(sudo()?.args(["systemctl", "daemon-reload"]));
    }
    if !of_job(&[Job::Ssh]).is_empty() {
        steps.push(sudo()?.args(["sshd", "-t"]));
        steps.push(sudo()?.args(["systemctl", "reload", "ssh"]));
    }
    let triggers = of_job(&[Job::Trigger]);
    if !triggers.is_empty() {
        steps.push(
            sudo()?
                .args(["systemctl", "enable", "--now"])
                .args(triggers.iter().map(|(tool, _)| tool.name.as_str())),
        );
    }
    Ok(steps)
}

/// Whether `step` ran to a good end, said to `output` as it starts, and
/// its status where it ends otherwise.
///
/// # Errors
///
/// It could not be started or waited for.
fn ran(step: &Program, output: &Output) -> Result<bool, Error> {
    output.note(&format!("running {}", step.said()));
    let exit = step.run_in_place()?;
    if !exit.success() {
        output.error(&format!(
            "{} ended with status {}",
            step.said(),
            exit.status()
        ));
    }
    Ok(exit.success())
}

/// `cargo xtask setup`: what this machine lacks of the rows of the list
/// `scope` needs installed -- or, `check`, only said. Whether nothing a
/// setup can give is lacking at the end: a device the machine does not
/// offer -- KVM on a machine that boots no virtual machine -- and a file
/// not placed by hand are said, and the stages and roles that need them
/// refuse to start where they are asked. The workspace's programs the
/// scope needs are built first ([`build`]); the machine is then looked at
/// through `look`, before and again after [`steps`] are run, each in turn,
/// until one fails.
///
/// # Errors
///
/// The list could not be read, or an installer could not be found or
/// started.
pub fn setup(
    root: &Path,
    check: bool,
    scope: &Scope,
    output: &Output,
    look: &dyn Fn() -> Host,
) -> Result<bool, Error> {
    if let Some(role) = scope.roles.iter().find(|role| !role.set_up_by_the_driver()) {
        return Err(Error::Unbuilt { role: *role });
    }
    let tools = read_file(&root.join(LIST))?;
    let host = look();
    let needed = |kind: Kind| -> Vec<&Tool> {
        tools
            .iter()
            .filter(|tool| tool.kind == kind && tool.needed_by(scope))
            .collect()
    };
    if !check
        && let Some(step) = build(root, &host, &needed(Kind::Own))?
        && !ran(&step, output)?
    {
        return Ok(false);
    }
    let (lacked, offered) = parted(root, &tools, scope, &host);
    if !offered.is_empty() {
        output.note(&listed(
            "this machine lacks what no setup can give it, a device it offers or a file placed by hand, and what needs it does not start here:",
            &offered,
        ));
    }
    if lacked.is_empty() {
        output.note(&format!(
            "this machine has everything of {LIST} a setup can give"
        ));
        return Ok(true);
    }
    output.note(&listed(
        &format!("this machine lacks {} thing(s):", lacked.len()),
        &lacked,
    ));
    if check {
        return Ok(false);
    }
    for step in steps(root, &host, &needed(Kind::Job), &lacked, &offered)? {
        if !ran(&step, output)? {
            return Ok(false);
        }
    }
    let (left, _) = parted(root, &tools, scope, &look());
    if left.is_empty() {
        output.note("this machine now has everything a setup can give");
        Ok(true)
    } else {
        output.error(&listed(
            "the setup ran, and this machine still lacks:",
            &left,
        ));
        Ok(false)
    }
}

/// `docs/host-tools.md`, written from the list.
#[must_use]
pub fn page(tools: &[Tool]) -> String {
    let mut page = String::from(
        "<!-- @generated by `cargo xtask generate host-tools` from ci/tools.tsv \
         (decision 0200); never edited by hand. -->\n\n\
         # The host's tools\n\n\
         Everything a machine needs to develop and test atomos, from the one list \
         [`ci/tools.tsv`](../ci/tools.tsv). On a Debian 13 machine, with Git, a C \
         compiler and rustup:\n\n\
         ```sh\n\
         sudo apt install git build-essential rustup\n\
         cargo xtask setup\n\
         ```\n\n\
         `cargo xtask setup` installs what the machine lacks: the packages, Vale, \
         the devices' access and the settings through `ci/host-setup.sh`, as root, \
         the one part that needs it, the programs cargo installs as the person, \
         at the versions pinned below, and a role's programs and jobs from the \
         checkout, built as the person and installed as root through `sudo`. \
         `cargo xtask setup --check` only says what is missing. `--for` names the \
         stages, groups or roles to set up for -- `--for package` what building and \
         packaging atomos needs, as the README does -- and none, every stage. Every \
         run of `cargo xtask ci` looks first at what its stages need, and starts no \
         job on a machine that lacks any of it. A device only the machine can offer \
         and a file placed by hand are said by the setup, and what needs them does \
         not start without them.\n\n",
    );
    let named = |word| words(&group(word).unwrap_or_default());
    let _ = writeln!(
        page,
        "The stages are named as `cargo xtask ci --list` names them, or by a group: \
         `all`, every stage; `compile`, every stage that compiles; `workspace`, those \
         that compile every crate, the atomos Desktop's among them -- {}; `tests`, \
         those that run the crates' tests -- {}.",
        named("workspace"),
        named("tests"),
    );
    let _ = writeln!(
        page,
        "\nA role is a host's part in making a release (decision 0115), bound to a \
         host by one command there, `cargo xtask setup --for <role>`, so that it moves \
         to another host so. Set up for a role, a host has the rows that name it and \
         those of every stage it runs: `{}`, the publishing builder, runs stage 3 -- \
         {} -- and builds the one release; `{}`, the publisher, has its own rows alone. \
         `{}`, the signer's host, builds nothing and runs nothing of the driver: no setup \
         is for it, its programs are built on the publishing builder and its owner lays \
         its rows there by hand (docs/releases.md, \"Setting up the release hosts\"). A \
         row a role alone names is never looked at by a run of `cargo xtask ci`.",
        Role::ReleaseBuild.word(),
        words(&Role::ReleaseBuild.stages()),
        Role::ReleasePublish.word(),
        Role::ReleaseSign.word(),
    );
    for kind in Kind::ALL {
        let rows: Vec<&Tool> = tools.iter().filter(|tool| tool.kind == kind).collect();
        if rows.is_empty() {
            continue;
        }
        let heading = match kind {
            Kind::Package => "Debian's packages",
            Kind::Cargo => "Programs cargo installs",
            Kind::Program => "Programs a script installs",
            Kind::Device => "Devices",
            Kind::Setting => "Settings",
            Kind::Job => "Jobs of systemd",
            Kind::Own => "Programs of the workspace",
            Kind::Placed => "Files placed by hand",
        };
        let _ = write!(
            page,
            "\n## {heading}\n\n| Name | Version | Scope | Why |\n| --- | --- | --- | --- |\n"
        );
        for tool in rows {
            let _ = writeln!(
                page,
                "| `{}` | {} | {} | {} |",
                tool.name,
                tool.version.as_deref().unwrap_or(match kind {
                    Kind::Package => "Debian 13's",
                    _ => "--",
                }),
                tool.written.replace(',', ", "),
                tool.why.replace('|', "\\|"),
            );
        }
    }
    page
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{
        Host, Job, Kind, Linked, Malformed, Missing, Scope, Tool, installed, lacking, linking,
        missing, page, read, said_missing, setup, steps,
    };
    use crate::model::{Role, Stage, Tier};

    /// Every row of `tools` one of `stages` needs that `host` lacks, as
    /// the preflight looks: no job or program of the workspace among them,
    /// so no checkout.
    fn looked(tools: &[Tool], stages: &[Stage], host: &Host) -> Vec<Missing> {
        lacking(Path::new("/nonexistent"), tools, &Scope::of(stages), host)
    }

    const LIST: &str = "# kind\tname\tversion\tscope\twhy\n\
                        package\tgit\t-\tall\tthe tree is read through it\n\
                        \n\
                        cargo\tcargo-deny\t0.20.2\tdeps\tlicences and bans\n\
                        program\tvale\t3.31.0\tdocs,docbuild\tthe manual's style\n\
                        device\t/dev/null\t-\teffect\tanything\n\
                        setting\tsubordinate-ids\t-\ttests\tthe build sandbox\n\
                        setting\tperf-events\t-\tcompile\tprofiles\n";

    #[test]
    fn the_list_reads_into_rows_with_their_stages() {
        let tools = read(LIST).expect("read");
        assert_eq!(tools.len(), 6);
        assert_eq!(tools[0].stages.len(), Stage::ALL.len());
        assert_eq!(tools[1].version.as_deref(), Some("0.20.2"));
        assert_eq!(tools[2].stages, [Stage::Docs, Stage::Docbuild]);
        assert_eq!(
            tools[4].stages,
            [
                Stage::Affected,
                Stage::Mechanism,
                Stage::Coverage,
                Stage::Flakes,
                Stage::Mutation
            ]
        );
        assert!(
            !tools[5].stages.contains(&Stage::Docs) && tools[5].stages.contains(&Stage::Clippy)
        );
        assert_eq!(
            tools[1].install(),
            "cargo install --locked cargo-deny --version 0.20.2"
        );
        assert_eq!(tools[0].install(), "sudo bash ci/host-setup.sh");
        assert_eq!(
            tools[3].install(),
            "the machine has to offer it: no setup can"
        );
        // A group said as a sentence lists it.
        assert_eq!(
            super::words(&[Stage::Clippy, Stage::Replay, Stage::Fuzz]),
            "clippy, replay and fuzz"
        );
        assert_eq!(super::words(&[Stage::Replay]), "replay");
        assert_eq!(super::words(&[]), "");
        let workspace = super::group("workspace").expect("a group");
        assert!(
            workspace.contains(&Stage::Clippy) && !workspace.contains(&Stage::Contract),
            "{workspace:?}"
        );
        for kind in Kind::ALL {
            assert_ne!(kind.word(), "");
        }
    }

    /// A checkout whose list is `list`, its root's script and cargo
    /// written as programs that leave a mark in the checkout -- the root's
    /// the names it was handed, in `asked` -- and say `status`, and the
    /// host as the marks make it: Git installed once the root's script was
    /// asked for it, and nothing else.
    fn checkout(list: &str, status: u8) -> (tempfile::TempDir, impl Fn() -> Host) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().to_owned();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::create_dir_all(root.join("bin")).expect("made");
        std::fs::write(root.join("ci/tools.tsv"), list).expect("written");
        std::fs::write(
            root.join("ci/host-setup.sh"),
            "printf '%s\\n' \"$@\" > asked\n",
        )
        .expect("written");
        // sudo runs what it is handed; cargo leaves the tool it installed.
        atomos_testkit::executable::write(
            root.join("bin/sudo"),
            format!("#!/bin/sh\n\"$@\"\nexit {status}\n"),
            0o755,
        );
        atomos_testkit::executable::write(
            root.join("bin/cargo"),
            format!(
                "#!/bin/sh\nprintf '#!/bin/sh\\necho \"%s %s\"\\n' \"$3\" \"$5\" > \"bin/$3\"; chmod +x \"bin/$3\"\nexit {status}\n"
            ),
            0o755,
        );
        let look = move || Host {
            packages: std::fs::read_to_string(root.join("asked"))
                .unwrap_or_default()
                .lines()
                .filter(|name| *name == "git")
                .map(str::to_owned)
                .collect(),
            path: vec![root.join("bin")],
            user: "nick".to_owned(),
            subordinate: ("nick:1:2\n".to_owned(), "nick:1:2\n".to_owned()),
            perf: Some(2),
            ..Host::default()
        };
        (directory, look)
    }

    #[test]
    fn the_setup_installs_what_is_lacking_root_only_for_what_needs_it() {
        let list = "package\tgit\t-\tall\tthe tree\n\
                    cargo\tcargo-deny\t0.20.2\tdeps\tlicences\n\
                    device\t/nonexistent/kvm\t-\teffect\tmachines\n";
        let output = atomos_output::Output::new(false);
        let all = Scope::of(&Stage::ALL);
        let (directory, look) = checkout(list, 0);
        assert!(
            !setup(directory.path(), true, &all, &output, &look).expect("looked"),
            "only said"
        );
        assert!(
            !directory.path().join("asked").exists(),
            "nothing installed by --check"
        );
        assert!(setup(directory.path(), false, &all, &output, &look).expect("set up"));
        assert!(
            directory.path().join("asked").exists(),
            "the root's part ran"
        );
        assert!(
            directory.path().join("bin/cargo-deny").exists(),
            "cargo installed its tool"
        );
        assert!(
            setup(directory.path(), false, &all, &output, &look).expect("again"),
            "nothing left, KVM said only"
        );
        // Only a cargo tool lacking: no root asked for.
        let (directory, look) = checkout("cargo\tcargo-deny\t0.20.2\tdeps\tlicences\n", 0);
        assert!(setup(directory.path(), false, &all, &output, &look).expect("set up"));
        assert!(
            !directory.path().join("asked").exists(),
            "root not asked for a cargo tool"
        );
        // An installer that fails stops the setup.
        let (directory, look) = checkout(list, 1);
        assert!(!setup(directory.path(), false, &all, &output, &look).expect("ran"));
        // One that ends well, and gives nothing: still lacking.
        let (directory, look) = checkout("package\tvim\t-\tall\tan editor\n", 0);
        assert!(!setup(directory.path(), false, &all, &output, &look).expect("ran"));
        // No sudo to be found, or no list.
        let bare = || Host::default();
        assert_eq!(
            setup(directory.path(), false, &all, &output, &bare)
                .map_err(|error| atomos_error::said(&error)),
            Err("sudo, which the setup runs, is not found along PATH".to_owned())
        );
        assert!(
            setup(
                &directory.path().join("nowhere"),
                false,
                &all,
                &output,
                &bare
            )
            .is_err()
        );
    }

    /// `setup --for` takes stages, groups and roles, a role for every stage
    /// it runs as well (D-20261224-0010): a stage, a group, a role that
    /// runs stages, one that runs none, a word of none; the release tier
    /// the publishing builder runs as `Stage::tiers` says it.
    ///
    /// Verifies: REQ-CI-381. Technique: partition. Oracle: specification.
    #[test]
    fn a_setup_s_scope_is_read_from_stages_groups_and_roles() {
        assert_eq!(super::scope("package"), Ok(Scope::of(&[Stage::Package])));
        assert_eq!(
            super::scope("coverage,tests,docs"),
            Ok(Scope::of(&[
                Stage::Docs,
                Stage::Affected,
                Stage::Mechanism,
                Stage::Coverage,
                Stage::Flakes,
                Stage::Mutation
            ]))
        );
        assert_eq!(super::scope("all"), Ok(Scope::of(&Stage::ALL)));
        assert!(Scope::default().is_empty());
        let release: Vec<Stage> = Stage::ALL
            .into_iter()
            .filter(|stage| stage.tiers().contains(&Tier::Release))
            .collect();
        assert_eq!(
            super::scope("release-build"),
            Ok(Scope {
                stages: release.clone(),
                roles: vec![Role::ReleaseBuild],
            })
        );
        assert_eq!(
            super::scope("release-sign"),
            Ok(Scope {
                stages: Vec::new(),
                roles: vec![Role::ReleaseSign],
            })
        );
        // A role beside a stage the release tier does not run, both roles
        // named, each once.
        let both = super::scope("release-sign,fuzz,release-build,release-sign").expect("read");
        assert!(!both.is_empty());
        assert_eq!(both.roles, [Role::ReleaseBuild, Role::ReleaseSign]);
        assert_eq!(both.stages.len(), release.len() + 1);
        assert!(both.stages.contains(&Stage::Fuzz));
        assert_eq!(
            super::scope("package,pakage").map_err(|error| error.to_string()),
            Err(
                "unknown stage, group or role: pakage (a stage, all, compile, workspace, tests, \
                 release-build, release-sign or release-publish)"
                    .to_owned()
            )
        );
        assert_eq!(
            super::scope("release-signer").map_err(|error| error.word),
            Err("release-signer".to_owned())
        );
        assert_eq!(
            super::scope("").map_err(|error| error.word),
            Err(String::new())
        );
    }

    /// A row's scope names stages, groups and roles, and a role a row
    /// names is that row's alone -- it widens to no stage
    /// (D-20261224-0010): a stage, a group, a role, a role beside a group,
    /// a word of none, refused by its line.
    ///
    /// Verifies: REQ-CI-382, REQ-CI-6092. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_s_scope_names_stages_groups_and_roles() {
        let tools = read(
            "package\tgit\t-\tdocs\tthe tree\n\
             package\tpkg-config\t-\tcompile\tlibraries\n\
             placed\t/etc/atomos/release-key\t-\trelease-sign\tthe key\n\
             package\topenssh-client\t-\ttests,release-sign\tsftp\n",
        )
        .expect("read");
        assert_eq!(tools[0].stages, [Stage::Docs]);
        assert_eq!(tools[0].roles, []);
        assert!(tools[1].stages.contains(&Stage::Clippy) && tools[1].roles.is_empty());
        assert_eq!(tools[2].stages, []);
        assert_eq!(tools[2].roles, [Role::ReleaseSign]);
        assert_eq!(tools[2].written, "release-sign");
        assert_eq!(tools[3].stages, super::group("tests").expect("a group"));
        assert_eq!(tools[3].roles, [Role::ReleaseSign]);
        assert_eq!(
            read("package\tgit\t-\tall\twhy\npackage\tssh\t-\trelease-buidl\twhy\n")
                .map_err(|error| atomos_error::said(&error)),
            Err(
                "ci/tools.tsv, line 2: unknown stage, group or role: release-buidl (a stage, all, \
                 compile, workspace, tests, release-build, release-sign or release-publish)"
                    .to_owned()
            )
        );
    }

    /// The publishing builder's group is every row of the release tier's
    /// stages and its own, the signer's host's its own rows alone, and a
    /// row a role alone names is no stage's to need (D-20261224-0010): rows
    /// of a stage of the release tier, of a stage of none, of a group, of
    /// each role and of both, against `Stage::tiers`.
    ///
    /// Verifies: REQ-CI-379, REQ-CI-381, REQ-CI-6092. Technique: partition. Oracle: specification.
    #[test]
    fn a_role_s_group_is_its_stages_rows_and_its_own() {
        let tools = read(
            "package\tlibpam0g-dev\t-\tcompile\tthe release links -lpam\n\
             package\tdpkg-dev\t-\tpackage\tthe package\n\
             cargo\tcargo-afl\t0.18.2\tfuzz\tcampaigns\n\
             package\topenssh-server\t-\trelease-build\tthe outbox\n\
             package\topenssh-client\t-\ttests,release-sign\tsftp\n\
             job\tsysusers.d/atomos-release.conf\t-\trelease-build,release-sign\tthe accounts\n\
             own\tatomos-release-signer\t-\trelease-sign\tthe signer\n",
        )
        .expect("read");
        let group = |words: &str| -> Vec<&str> {
            let scope = super::scope(words).expect("a scope");
            tools
                .iter()
                .filter(|tool| tool.needed_by(&scope))
                .map(|tool| tool.name.as_str())
                .collect()
        };
        // openssh-client is the tests' too, which stage 3's mechanism,
        // coverage and flakes stages run: the publishing builder has it.
        assert_eq!(
            group("release-build"),
            [
                "libpam0g-dev",
                "dpkg-dev",
                "openssh-server",
                "openssh-client",
                "sysusers.d/atomos-release.conf"
            ]
        );
        assert_eq!(
            group("release-sign"),
            [
                "openssh-client",
                "sysusers.d/atomos-release.conf",
                "atomos-release-signer"
            ]
        );
        // Every stage's run, the preflight's scope: no row a role alone
        // names.
        let run: Vec<&str> = tools
            .iter()
            .filter(|tool| tool.needed_by(&Scope::of(&Stage::ALL)))
            .map(|tool| tool.name.as_str())
            .collect();
        assert_eq!(
            run,
            ["libpam0g-dev", "dpkg-dev", "cargo-afl", "openssh-client"]
        );
        // The preflight of every stage, on a machine that has nothing,
        // lacks only the stages' rows.
        let lacked: Vec<String> = looked(&tools, &Stage::ALL, &Host::default())
            .into_iter()
            .map(|missing| missing.tool.name)
            .collect();
        assert_eq!(lacked, run);
    }

    /// The mutation stage runs the crates' tests -- cargo-mutants'
    /// baseline and every mutant -- so the `tests` group holds it.
    #[test]
    fn the_tests_group_holds_every_stage_that_runs_the_crates_tests() {
        assert_eq!(
            super::words(&super::group("tests").unwrap_or_default()),
            "affected, mechanism, coverage, flakes and mutation"
        );
    }

    #[test]
    fn a_setup_for_a_stage_installs_what_that_stage_needs_and_nothing_else() {
        let list = "package\tgit\t-\tall\tthe tree\n\
                    package\tdpkg-dev\t-\tpackage\tthe package's dependencies\n\
                    package\tweston\t-\ttests\tthe UI tests' compositor\n\
                    cargo\tcargo-deny\t0.20.2\tdeps\tlicences\n\
                    cargo\tcargo-deb\t3.8.0\tpackage\tthe package\n\
                    device\t/nonexistent/kvm\t-\teffect\tmachines\n\
                    device\t/nonexistent/vhost-net\t-\tpackage\tlinks\n";
        let output = atomos_output::Output::new(false);
        let (directory, look) = checkout(list, 0);
        // dpkg-dev stays lacking in this fixture, which installs Git alone.
        assert!(
            !setup(
                directory.path(),
                false,
                &Scope::of(&[Stage::Package]),
                &output,
                &look
            )
            .expect("ran")
        );
        let asked = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
        assert_eq!(
            asked, "git\ndpkg-dev\n/nonexistent/vhost-net\n",
            "the root's script is handed the package stage's rows alone"
        );
        assert!(directory.path().join("bin/cargo-deb").exists());
        assert!(
            !directory.path().join("bin/cargo-deny").exists(),
            "no tool of another stage"
        );
    }

    #[test]
    fn a_row_out_of_the_form_is_named_by_its_line() {
        let said = |text: &str| read(text).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said("package\tgit\n"),
            Err("ci/tools.tsv, line 1: 2 fields, where a row has five".to_owned())
        );
        assert_eq!(
            said("tool\tgit\t-\tall\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown kind \"tool\"".to_owned())
        );
        assert_eq!(
            said("package\t\t-\tall\twhy\n"),
            Err("ci/tools.tsv, line 1: a row names what it is and why".to_owned())
        );
        assert_eq!(
            said("cargo\tcargo-deny\t-\tdeps\twhy\n"),
            Err("ci/tools.tsv, line 1: a cargo row names its version".to_owned())
        );
        assert_eq!(
            said("package\tgit\t1\tall\twhy\n"),
            Err("ci/tools.tsv, line 1: a package row names no version, but -".to_owned())
        );
        assert_eq!(
            said("setting\tswap\t-\tall\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown setting \"swap\"".to_owned())
        );
        assert_eq!(
            said("package\tgit\t-\tlnt\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: unknown stage, group or role: lnt (a stage, all, compile, \
                 workspace, tests, release-build, release-sign or release-publish)"
                    .to_owned()
            )
        );
        assert_eq!(
            said("job\tatomos-release.socket\t-\trelease-sign\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: \"atomos-release.socket\" is no job of ci/jobs: a unit \
                 (.service, .path, .timer), or a .conf file of sysusers.d/, tmpfiles.d/ or \
                 sshd_config.d/"
                    .to_owned()
            )
        );
        for job in [
            "sysusers.d/",
            "sysusers.d/..",
            "tmpfiles.d/a/b.conf",
            "modules.d/a.conf",
            "units/a.service",
            "sysusers.d/atomos-release",
            "sshd_config.d/.conf",
            ".timer",
        ] {
            assert!(
                said(&format!("job\t{job}\t-\trelease-sign\twhy\n"))
                    .is_err_and(|said| said.contains("is no job of ci/jobs")),
                "{job}"
            );
        }
        assert_eq!(
            said("own\tatomos_release/signer\t-\trelease-sign\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: \"atomos_release/signer\" is no program of the workspace: \
                 its crate's name, lower-case letters, digits and hyphens"
                    .to_owned()
            )
        );
        for placed in [
            "etc/atomos/key",
            "/etc/../shadow",
            "/etc/atomos/",
            "/etc/./key",
        ] {
            assert_eq!(
                said(&format!("placed\t{placed}\t-\trelease-sign\twhy\n")),
                Err(format!(
                    "ci/tools.tsv, line 1: {placed:?} is no absolute path of plain names"
                )),
            );
        }
        assert_eq!(
            said("job\ta.service\t1\trelease-sign\twhy\n"),
            Err("ci/tools.tsv, line 1: a job row names no version, but -".to_owned())
        );
        assert_eq!(
            said("package\tgit\t-\tall\twhy\npackage\tgit\t-\tdocs\twhy\n"),
            Err("ci/tools.tsv, line 2: package git is listed twice".to_owned())
        );
        assert_eq!(read("").expect("no rows"), []);
        assert!(matches!(read("x"), Err(Malformed { line: 1, .. })));
    }

    #[test]
    fn an_installer_that_will_not_start_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join("ci/tools.tsv"),
            "package\tvim\t-\tall\tan editor\n",
        )
        .expect("written");
        // A file of sudo's name along PATH that is no program.
        std::fs::write(root.join("sudo"), "not a program").expect("written");
        let look = || Host {
            path: vec![root.to_owned()],
            ..Host::default()
        };
        let error = setup(
            root,
            false,
            &Scope::of(&Stage::ALL),
            &atomos_output::Output::new(false),
            &look,
        )
        .expect_err("not started");
        let said = atomos_error::said(&error);
        assert!(said.contains("could not be started"), "{said}");
    }

    /// A 64-bit little-endian ELF header and a program header of each of
    /// `kinds`, as elf(5) lays them out.
    fn elf(kinds: &[u32]) -> Vec<u8> {
        let mut program = vec![0; 64];
        program[..6].copy_from_slice(b"\x7fELF\x02\x01");
        program[0x20..0x28].copy_from_slice(&64_u64.to_le_bytes());
        program[0x36..0x38].copy_from_slice(&56_u16.to_le_bytes());
        let count = u16::try_from(kinds.len()).expect("few");
        program[0x38..0x3a].copy_from_slice(&count.to_le_bytes());
        for kind in kinds {
            let mut header = vec![0; 56];
            header[..4].copy_from_slice(&kind.to_le_bytes());
            program.extend(header);
        }
        program
    }

    #[test]
    fn a_program_is_linked_dynamically_where_it_asks_for_an_interpreter() {
        // PT_LOAD and PT_NOTE alone; PT_PHDR, PT_INTERP and PT_LOAD.
        assert_eq!(linking(&elf(&[1, 4])), Linked::Statically);
        assert_eq!(linking(&elf(&[6, 3, 1])), Linked::Dynamically);
        assert_eq!(linking(&elf(&[])), Linked::Statically);
        // A script, nothing, a 32-bit program, a big-endian one.
        assert_eq!(linking(b"#!/bin/sh\n"), Linked::Unknown);
        assert_eq!(linking(b""), Linked::Unknown);
        let mut narrow = elf(&[3]);
        narrow[4] = 1;
        assert_eq!(linking(&narrow), Linked::Unknown);
        let mut big = elf(&[3]);
        big[5] = 2;
        assert_eq!(linking(&big), Linked::Unknown);
        // Headers it counts and does not hold, and headers past the end of
        // every address.
        let mut cut = elf(&[1, 3]);
        cut.truncate(64 + 56);
        assert_eq!(linking(&cut), Linked::Unknown);
        let mut far = elf(&[1]);
        far[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(linking(&far), Linked::Unknown);
        let mut short = elf(&[]);
        short.truncate(0x30);
        assert_eq!(linking(&short), Linked::Unknown);
    }

    #[test]
    fn a_package_whose_program_must_be_static_is_lacking_while_it_is_not() {
        let tools = read("package\tbusybox-static\t-\ttests\tthe sandbox's root\n").expect("read");
        let found = |linked: Option<Linked>| {
            let host = Host {
                packages: BTreeSet::from(["busybox-static".to_owned()]),
                linked: linked
                    .map(|linked| (PathBuf::from("/usr/bin/busybox"), linked))
                    .into_iter()
                    .collect(),
                ..Host::default()
            };
            looked(&tools, &[Stage::Affected], &host)
                .into_iter()
                .map(|missing| missing.found)
                .collect::<Vec<_>>()
        };
        assert_eq!(found(Some(Linked::Statically)), Vec::<String>::new());
        // Debian's busybox, which replaced the static one's program.
        assert_eq!(
            found(Some(Linked::Dynamically)),
            [
                "installed, and /usr/bin/busybox is linked dynamically: a test starts it in a root that holds no library"
            ]
        );
        let unread = ["installed, and /usr/bin/busybox is no 64-bit ELF program to be read"];
        assert_eq!(found(Some(Linked::Unknown)), unread);
        assert_eq!(found(None), unread);
        assert_eq!(
            looked(&tools, &[Stage::Affected], &Host::default())[0].found,
            "not installed"
        );
    }

    #[test]
    fn the_host_is_read_from_its_files_and_its_environment() {
        let files = |path: &str| match path {
            "/var/lib/dpkg/status" => b"Package: git\nStatus: install ok installed\n".to_vec(),
            "/etc/subuid" => b"ada:1:2\n".to_vec(),
            "/proc/sys/kernel/perf_event_paranoid" => b"2\n".to_vec(),
            "/usr/bin/busybox" => elf(&[1]),
            _ => Vec::new(),
        };
        let variables = |name: &str| match name {
            "PATH" => Some("/a:/b".into()),
            "LOGNAME" => Some("ada".into()),
            _ => None,
        };
        let host = Host::read(&files, &variables);
        assert_eq!(host.packages, BTreeSet::from(["git".to_owned()]));
        assert_eq!(host.unread, None);
        assert_eq!(host.path, [PathBuf::from("/a"), PathBuf::from("/b")]);
        assert_eq!(host.user, "ada", "the login's name where USER is not set");
        assert_eq!(host.subordinate, ("ada:1:2\n".to_owned(), String::new()));
        assert_eq!(host.perf, Some(2));
        assert_eq!(
            host.linked.get(std::path::Path::new("/usr/bin/busybox")),
            Some(&Linked::Statically)
        );
        let bare = Host::read(&|_| Vec::new(), &|_| None);
        assert!(bare.path.is_empty() && bare.user.is_empty() && bare.perf.is_none());
        assert_eq!(
            bare.linked.get(std::path::Path::new("/usr/bin/busybox")),
            Some(&Linked::Unknown)
        );
        let named = Host::read(&files, &|name| (name == "USER").then(|| "bob".into()));
        assert_eq!(named.user, "bob");
        // A status file that does not read: no package, and why kept.
        let broken = Host::read(
            &|path| match path {
                "/var/lib/dpkg/status" => b"Package: git\n".to_vec(),
                _ => Vec::new(),
            },
            &|_| None,
        );
        assert!(broken.packages.is_empty());
        assert_eq!(broken.unread, installed("Package: git\n").err());
        // This machine's own look at an empty list lacks nothing.
        assert_eq!(missing(Path::new("."), &[], &Stage::ALL), []);
    }

    #[test]
    fn a_stage_named_twice_is_needed_once_and_a_program_that_will_not_start_is_said() {
        let tools = read("program\tvale\t3.31.0\tdocs,tests,affected\twhy\n").expect("read");
        assert_eq!(
            tools[0].stages,
            [
                Stage::Docs,
                Stage::Affected,
                Stage::Mechanism,
                Stage::Coverage,
                Stage::Flakes,
                Stage::Mutation
            ]
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // A file of its name that is no program: found, and not started.
        std::fs::write(directory.path().join("vale"), "not a program").expect("written");
        let host = Host {
            path: vec![directory.path().to_owned()],
            ..Host::default()
        };
        let lacked = looked(&tools, &[Stage::Docs], &host);
        assert_eq!(lacked.len(), 1);
        assert!(
            lacked[0].found.contains("could not be started"),
            "{}",
            lacked[0].found
        );
    }

    /// Technique: one equivalence class per want, flag and state that
    /// decides whether a package is settled, and a database that does not
    /// read; oracle: dpkg(1)'s definitions of each, as
    /// `atomos_debian::status::Status::settled` holds them.
    #[test]
    fn dpkg_s_status_says_what_is_installed() {
        // Held is installed: before decision 0273 this reader took only
        // `install ok installed`, and a package on hold read as missing.
        // One about to be removed, or needing to be installed again, is
        // not settled.
        let status = "Package: git\nStatus: install ok installed\nVersion: 1\n\n\
                      Package: vim\nStatus: deinstall ok config-files\n\n\
                      Package: make\nStatus: hold ok installed\n\n\
                      Package: curl\nStatus: deinstall ok installed\n\n\
                      Package: wget\nStatus: install reinstreq installed\n\n\
                      Package: gcc\nStatus: install ok unpacked\n\n\
                      Package: bash\nStatus: install ok installed\n";
        assert_eq!(
            installed(status),
            Ok(BTreeSet::from([
                "bash".to_owned(),
                "git".to_owned(),
                "make".to_owned()
            ]))
        );
        assert!(installed("Package: git\n").is_err());
    }

    /// A program `name` that says `said` when asked its version, written by
    /// a process of its own (§5d rule 36).
    fn program(directory: &std::path::Path, name: &str, said: &str) {
        atomos_testkit::executable::write(
            directory.join(name),
            format!("#!/bin/sh\necho '{said}'\n"),
            0o755,
        );
    }

    /// `bindgen-cli` installs `bindgen`, which is no cargo subcommand: it
    /// is looked for under its program's name and asked `--version` alone,
    /// as it says its version only so.
    #[test]
    fn a_cargo_package_whose_program_is_named_otherwise_is_looked_for_as_that_program() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::executable::write(
            directory.path().join("bindgen"),
            "#!/bin/sh\n[ \"$#:$1\" = '1:--version' ] && echo 'bindgen 0.73.2'\n",
            0o755,
        );
        let tools =
            read("cargo\tbindgen-cli\t0.73.2\tdeps\tthe binding\n").expect("a row of its own");
        assert_eq!(tools[0].program(), "bindgen");
        assert_eq!(
            tools[0].install(),
            "cargo install --locked bindgen-cli --version 0.73.2"
        );
        let host = Host {
            path: vec![directory.path().to_owned()],
            ..Host::default()
        };
        assert_eq!(looked(&tools, &[Stage::Deps], &host), []);
        let older = read("cargo\tbindgen-cli\t0.72.1\tdeps\tthe binding\n").expect("a row");
        let lacked = looked(&older, &[Stage::Deps], &host);
        assert!(
            lacked[0]
                .found
                .ends_with("says \"bindgen 0.73.2\", not 0.72.1"),
            "{lacked:?}"
        );
        // A package row of the same name is looked for under that name.
        let package = read("program\tbindgen-cli\t0.73.2\tdeps\tthe binding\n").expect("a row");
        assert_eq!(package[0].program(), "bindgen-cli");
    }

    #[test]
    fn the_preflight_names_what_the_stages_need_and_the_machine_lacks() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // A cargo tool says its version only when asked as cargo asks it.
        atomos_testkit::executable::write(
            directory.path().join("cargo-deny"),
            "#!/bin/sh\n[ \"$1 $2 $CARGO\" = 'deny --version cargo' ] && echo 'cargo-deny 0.20.2'\n",
            0o755,
        );
        program(directory.path(), "vale", "vale version 3.12.0");
        let tools = read(LIST).expect("read");
        let host = Host {
            packages: BTreeSet::from(["git".to_owned()]),
            path: vec![PathBuf::from("/nonexistent"), directory.path().to_owned()],
            user: "nick".to_owned(),
            subordinate: ("nick:100000:65536\n".to_owned(), "other:1:2\n".to_owned()),
            perf: Some(3),
            ..Host::default()
        };
        assert_eq!(looked(&tools, &[Stage::Deps, Stage::Format], &host), []);
        // A status that does not read lacks every package, and says why.
        let unread = Host {
            unread: installed("Package: git\n").err(),
            ..host.clone()
        };
        let lacked = looked(&tools, &[Stage::Deps, Stage::Format], &unread);
        assert!(
            lacked
                .iter()
                .any(|missing| missing.found.starts_with("dpkg's status does not read")),
            "{lacked:?}"
        );
        let lacked = looked(&tools, &Stage::ALL, &host);
        let names: Vec<(&str, &str)> = lacked
            .iter()
            .map(|missing| (missing.tool.name.as_str(), missing.found.as_str()))
            .collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(
            names[0].0 == "vale"
                && names[0]
                    .1
                    .ends_with("says \"vale version 3.12.0\", not 3.31.0"),
            "{names:?}"
        );
        assert_eq!(names[1].0, "subordinate-ids");
        assert_eq!(
            names[2],
            (
                "perf-events",
                "perf_event_paranoid is 3, where a person's own processes are profiled at 2"
            )
        );
        let said = said_missing(&lacked);
        assert!(said.starts_with("this machine lacks 3 thing(s) the run needs, so it starts no job:\n  program vale 3.31.0: "), "{said}");
        assert!(
            said.contains("-- sudo bash ci/host-setup.sh; needed by docs,docbuild"),
            "{said}"
        );
        let bare = Host::default();
        let lacked = looked(&tools, &[Stage::Deps, Stage::Effect], &bare);
        let found: Vec<&str> = lacked
            .iter()
            .map(|missing| missing.found.as_str())
            .collect();
        assert_eq!(
            found,
            [
                "not installed",
                "not found along PATH",
                "perf_event_paranoid is unknown, where a person's own processes are profiled at 2"
            ]
        );
        let device = Tool {
            kind: Kind::Device,
            name: "/nonexistent/kvm".to_owned(),
            version: None,
            stages: vec![Stage::Effect],
            roles: Vec::new(),
            written: "effect".to_owned(),
            why: "machines".to_owned(),
        };
        let lacked = looked(&[device], &[Stage::Effect], &bare);
        assert!(
            lacked[0]
                .found
                .starts_with("not to be opened for reading and writing: "),
            "{lacked:?}"
        );
        assert_ne!(Host::this().path, Vec::<PathBuf>::new());
    }

    #[test]
    fn the_page_lists_every_row_under_its_kind() {
        let written = page(&read(LIST).expect("read"));
        assert!(written.contains("\n## Debian's packages\n\n| Name | Version | Scope | Why |\n| --- | --- | --- | --- |\n| `git` | Debian 13's | all | the tree is read through it |\n"), "{written}");
        assert!(
            written.contains("| `vale` | 3.31.0 | docs, docbuild | the manual's style |"),
            "{written}"
        );
        assert!(!page(&[]).contains("##"));
    }

    /// A role's rows, one of each new kind, and a second placed file that
    /// is no key.
    const ROLE: &str = "job\tatomos-release-sign.service\t-\trelease-sign\tthe signer's unit\n\
                        job\tsysusers.d/atomos-release.conf\t-\trelease-build,release-sign\taccounts\n\
                        own\tatomos-release-signer\t-\trelease-sign\tthe signer\n\
                        placed\t/etc/atomos/release-key\t-\trelease-sign\tthe key\n\
                        placed\t/etc/atomos/release-builder\t-\trelease-sign\tthe builder\n";

    /// A role's rows say how each is had, and the page lists them under
    /// their kinds and the roles by what they run: one row of each new
    /// kind, the release tier's stages as `Role::stages` says them.
    ///
    /// Verifies: REQ-CI-383. Technique: partition. Oracle: specification.
    #[test]
    fn a_role_s_rows_say_how_they_are_had_and_the_page_lists_them() {
        let tools = read(ROLE).expect("read");
        assert_eq!(
            tools[0].install(),
            "cargo xtask setup, which installs ci/jobs/atomos-release-sign.service as root"
        );
        assert_eq!(
            tools[2].install(),
            "cargo xtask setup, which builds it and installs it as \
             /usr/local/libexec/atomos/atomos-release-signer as root"
        );
        assert_eq!(
            tools[3].install(),
            "placed by hand: docs/releases.md, \"Setting up the release hosts\""
        );
        let written = page(&tools);
        for heading in [
            "Jobs of systemd",
            "Programs of the workspace",
            "Files placed by hand",
        ] {
            assert!(
                written.contains(&format!(
                    "\n## {heading}\n\n| Name | Version | Scope | Why |\n"
                )),
                "{written}"
            );
        }
        assert!(
            written.contains(
                "| `sysusers.d/atomos-release.conf` | -- | release-build, release-sign | accounts |"
            ),
            "{written}"
        );
        assert!(
            written.contains(&format!(
                "`release-build`, the publishing builder, runs stage 3 -- {} -- and builds the one \
                 release; `release-publish`, the publisher, has its own rows alone. \
                 `release-sign`, the signer's host, builds nothing and runs nothing of the driver: \
                 no setup is for it",
                super::words(&Role::ReleaseBuild.stages())
            )),
            "{written}"
        );
    }

    /// Where each job is installed, by its name: a unit to systemd's
    /// directory of the administrator's units, a declaration to its
    /// directory under `/etc`, each of the six kinds of name.
    ///
    /// Verifies: REQ-CI-381. Technique: partition. Oracle: specification.
    #[test]
    fn a_job_is_installed_where_its_kind_is_read() {
        for (name, job, installed) in [
            ("a.service", Job::Service, "etc/systemd/system/a.service"),
            ("a.path", Job::Trigger, "etc/systemd/system/a.path"),
            ("a.timer", Job::Trigger, "etc/systemd/system/a.timer"),
            ("sysusers.d/a.conf", Job::Accounts, "etc/sysusers.d/a.conf"),
            (
                "tmpfiles.d/a.conf",
                Job::Directories,
                "etc/tmpfiles.d/a.conf",
            ),
            (
                "sshd_config.d/a.conf",
                Job::Ssh,
                "etc/ssh/sshd_config.d/a.conf",
            ),
        ] {
            assert_eq!(
                Job::of(name),
                Some((job, PathBuf::from(installed))),
                "{name}"
            );
        }
    }

    /// A checkout and a machine's root of the test's own, the checkout
    /// holding the files `files` names, each with its bytes.
    fn checkout_and_machine(files: &[(&str, &[u8])]) -> (tempfile::TempDir, tempfile::TempDir) {
        let checkout = tempfile::tempdir().expect("a checkout of the test's own");
        let machine = tempfile::tempdir().expect("a machine's root of the test's own");
        for (path, bytes) in files {
            put(&checkout.path().join(path), bytes);
        }
        (checkout, machine)
    }

    /// `bytes` written at `path`, its directories made.
    fn put(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, bytes).expect("written");
    }

    /// What `host` lacks of `tools` for the signer's host, the checkout at
    /// `checkout`: each row's name and what was found.
    fn signer_s(checkout: &Path, tools: &[Tool], host: &Host) -> Vec<(String, String)> {
        let sign = Scope {
            stages: Vec::new(),
            roles: vec![Role::ReleaseSign],
        };
        lacking(checkout, tools, &sign, host)
            .into_iter()
            .map(|missing| (missing.tool.name, missing.found))
            .collect()
    }

    /// A job and a program of the workspace are lacking until the machine
    /// has the checkout's bytes at their place, a trigger until it is
    /// enabled too: missing, the same bytes, other bytes, not in the
    /// checkout, not built, a trigger not enabled and enabled, a row whose
    /// name is no job -- in a machine's root and a checkout of the test's
    /// own.
    ///
    /// Verifies: REQ-CI-381. Technique: state-transition, partition. Oracle: specification.
    #[test]
    fn a_role_s_job_and_program_are_lacking_until_installed_as_the_checkout_has_them() {
        let (checkout, machine) = checkout_and_machine(&[
            ("ci/jobs/atomos-release-sign.service", b"[Service]\n"),
            (
                "ci/jobs/atomos-release-sign.path",
                b"[Install]\nWantedBy=paths.target\n",
            ),
            ("target/release/atomos-release-signer", b"ELF"),
        ]);
        let (checkout, machine) = (checkout.path(), machine.path());
        let tools = read(
            "job\tatomos-release-sign.service\t-\trelease-sign\tunit\n\
             job\tsysusers.d/atomos-release.conf\t-\trelease-sign\taccounts\n\
             job\tatomos-release-sign.path\t-\trelease-sign\ttrigger\n\
             own\tatomos-release-signer\t-\trelease-sign\tthe signer\n",
        )
        .expect("read");
        let host = Host {
            root: machine.to_owned(),
            ..Host::default()
        };
        let unit = machine.join("etc/systemd/system/atomos-release-sign.service");
        let trigger = machine.join("etc/systemd/system/atomos-release-sign.path");
        let program = machine.join("usr/local/libexec/atomos/atomos-release-signer");
        let accounts = checkout.join("ci/jobs/sysusers.d/atomos-release.conf");
        let installed_accounts = machine.join("etc/sysusers.d/atomos-release.conf");
        let found = signer_s(checkout, &tools, &host);
        assert_eq!(found.len(), 4, "{found:#?}");
        let reads_not = |at: usize, path: &Path| {
            assert!(
                found[at]
                    .1
                    .starts_with(&format!("{} does not read: ", path.display())),
                "{found:#?}"
            );
        };
        reads_not(0, &unit);
        reads_not(1, &accounts);
        reads_not(2, &trigger);
        reads_not(3, &program);
        // The same bytes; other bytes; a trigger installed, not enabled.
        put(&accounts, b"u atomos-release -\n");
        put(&unit, b"[Service]\n");
        put(&installed_accounts, b"u other -\n");
        put(&trigger, b"[Install]\nWantedBy=paths.target\n");
        put(&program, b"ELF");
        let wants = machine.join("etc/systemd/system/paths.target.wants/atomos-release-sign.path");
        assert_eq!(
            signer_s(checkout, &tools, &host),
            [
                (
                    "sysusers.d/atomos-release.conf".to_owned(),
                    format!(
                        "{} is not the bytes of {}",
                        installed_accounts.display(),
                        accounts.display()
                    )
                ),
                (
                    "atomos-release-sign.path".to_owned(),
                    format!("not enabled: {} is not there", wants.display())
                )
            ]
        );
        put(&installed_accounts, b"u atomos-release -\n");
        std::fs::create_dir_all(wants.parent().expect("its directory")).expect("made");
        std::os::unix::fs::symlink(&trigger, &wants).expect("enabled");
        assert_eq!(signer_s(checkout, &tools, &host), []);
        // A program not built.
        let built = checkout.join("target/release/atomos-release-signer");
        std::fs::remove_file(&built).expect("removed");
        let unbuilt = signer_s(checkout, &tools, &host);
        assert_eq!(unbuilt.len(), 1, "{unbuilt:#?}");
        assert!(
            unbuilt[0]
                .1
                .starts_with(&format!("{} does not read: ", built.display())),
            "{unbuilt:#?}"
        );
        // A job row no reader made, whose name is no job.
        let made = Tool {
            kind: Kind::Job,
            name: "atomos.socket".to_owned(),
            version: None,
            stages: Vec::new(),
            roles: vec![Role::ReleaseSign],
            written: "release-sign".to_owned(),
            why: "made by hand".to_owned(),
        };
        assert_eq!(
            signer_s(checkout, &[made], &host),
            [(
                "atomos.socket".to_owned(),
                "atomos.socket is no job of ci/jobs".to_owned()
            )]
        );
    }

    /// A placed file is lacking until it is a regular file of root's that
    /// no one else may write, a key until no one else may read it either:
    /// missing, a directory, a link, not root's, a key of mode 0640 and
    /// 0600, a file that is no key at 0664 and 0644 -- in a machine's root
    /// of the test's own, whose superuser is the test's own user.
    ///
    /// Verifies: REQ-CI-380. Technique: partition. Oracle: specification.
    #[test]
    fn a_placed_file_is_lacking_until_it_is_root_s_and_a_key_root_s_alone() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let (checkout, machine) = checkout_and_machine(&[]);
        let (checkout, machine) = (checkout.path(), machine.path());
        let tools = read(
            "placed\t/etc/atomos/release-key\t-\trelease-sign\tthe key\n\
             placed\t/etc/atomos/release-builder\t-\trelease-sign\tthe builder\n",
        )
        .expect("read");
        let mine = std::fs::metadata(machine).expect("its owner").uid();
        let host = Host {
            root: machine.to_owned(),
            superuser: mine,
            ..Host::default()
        };
        let key = machine.join("etc/atomos/release-key");
        let builder = machine.join("etc/atomos/release-builder");
        let missing = signer_s(checkout, &tools, &host);
        assert_eq!(missing.len(), 2, "{missing:#?}");
        assert!(
            missing
                .iter()
                .all(|(_, found)| found.starts_with("not to be looked at: ")),
            "{missing:#?}"
        );
        put(&key, b"seed");
        put(&builder, b"ATOMOS_RELEASE_BUILDER=a@b\n");
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        mode(&key, 0o600);
        mode(&builder, 0o644);
        assert_eq!(signer_s(checkout, &tools, &host), []);
        // A key the group may read; a file the group may write.
        mode(&key, 0o640);
        mode(&builder, 0o664);
        assert_eq!(
            signer_s(checkout, &tools, &host),
            [
                (
                    "/etc/atomos/release-key".to_owned(),
                    "of mode 0640: a key is root's alone, 0600, never the group's or others'"
                        .to_owned()
                ),
                (
                    "/etc/atomos/release-builder".to_owned(),
                    "of mode 0664: a file placed by hand is written by root alone, 0644 at most"
                        .to_owned()
                )
            ]
        );
        // Files of another user than the superuser.
        let other = Host {
            superuser: mine.wrapping_add(1),
            ..host.clone()
        };
        let owned = format!("owned by user {mine}, not by root");
        assert_eq!(
            signer_s(checkout, &tools, &other),
            [
                ("/etc/atomos/release-key".to_owned(), owned.clone()),
                ("/etc/atomos/release-builder".to_owned(), owned)
            ]
        );
        // A directory and a link where a file is placed.
        std::fs::remove_file(&key).expect("removed");
        std::fs::create_dir(&key).expect("a directory");
        std::fs::remove_file(&builder).expect("removed");
        std::os::unix::fs::symlink(checkout, &builder).expect("a link");
        let not_a_file = "no regular file".to_owned();
        assert_eq!(
            signer_s(checkout, &tools, &host),
            [
                ("/etc/atomos/release-key".to_owned(), not_a_file.clone()),
                ("/etc/atomos/release-builder".to_owned(), not_a_file)
            ]
        );
    }

    /// The rows `text` reads into, each lacking.
    fn lacking_rows(text: &str) -> Vec<Missing> {
        read(text)
            .expect("read")
            .into_iter()
            .map(|tool| Missing {
                tool,
                found: String::new(),
            })
            .collect()
    }

    /// A role's follow-ups are those of the jobs it has, and no others: the
    /// publishing builder's -- its accounts, its directories, the SSH
    /// server's part, no unit -- read again, made, checked and reloaded,
    /// and nothing reloaded or enabled for units; the SSH server's part
    /// alone, no directories made either.
    ///
    /// Verifies: REQ-CI-381, REQ-CI-6092. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_role_s_follow_ups_are_those_of_the_jobs_it_has_and_no_others() {
        let (directory, host) = installers();
        let sudo = directory.path().join("sudo").display().to_string();
        let builder = "job\tsysusers.d/atomos-release.conf\t-\trelease-build\taccounts\n\
                       job\ttmpfiles.d/atomos-release-outbox.conf\t-\trelease-build\tthe outbox\n\
                       job\tsshd_config.d/atomos-release.conf\t-\trelease-build\tsshd\n";
        let ssh = "job\tsshd_config.d/atomos-release.conf\t-\trelease-build\tsshd\n";
        for (list, expected) in [
            (
                builder,
                vec![
                    "systemd-sysusers",
                    "systemd-tmpfiles --create",
                    "sshd -t",
                    "systemctl reload",
                ],
            ),
            (ssh, vec!["sshd -t", "systemctl reload"]),
        ] {
            let lacked = lacking_rows(list);
            let jobs: Vec<&Tool> = lacked.iter().map(|lacked| &lacked.tool).collect();
            let follow_ups: Vec<String> = steps(Path::new("/checkout"), &host, &jobs, &lacked, &[])
                .expect("sudo found")
                .iter()
                .map(crate::process::Program::said)
                .filter_map(|said| {
                    said.strip_prefix(&format!("{sudo} "))
                        .map(|command| command.split(' ').take(2).collect::<Vec<_>>().join(" "))
                })
                .filter(|command| !command.starts_with("install "))
                .collect();
            assert_eq!(follow_ups, expected, "{list}");
        }
    }

    /// A role's programs that do not build stop the setup there: nothing
    /// installed after them.
    ///
    /// Verifies: REQ-CI-381. Technique: fault injection. Oracle:
    /// specification.
    #[test]
    fn a_role_s_programs_that_do_not_build_stop_the_setup() {
        let output = atomos_output::Output::new(false);
        let (directory, look) = checkout(
            "own\tatomos-release-signer\t-\trelease-build\tthe verifier\n",
            1,
        );
        let builder = Scope {
            stages: Vec::new(),
            roles: vec![Role::ReleaseBuild],
        };
        assert!(!setup(directory.path(), false, &builder, &output, &look).expect("ran"));
        assert!(!directory.path().join("asked").exists());
    }

    /// The signer's host is set up by no driver, there or anywhere: a
    /// setup for it, or for it beside another role, is refused before
    /// anything is read, built or installed.
    ///
    /// Verifies: REQ-CI-6092. Technique: partition -- the signer's host
    /// alone, beside the builder, checked or set up. Oracle: decision 0115
    /// as amended 2026-12-26, the coordinator's ruling of 2026-12-27:
    /// nothing is built on the key's host.
    #[test]
    fn no_setup_is_for_the_signer_s_host_which_builds_nothing() {
        let output = atomos_output::Output::new(false);
        let (directory, look) = checkout(
            "own\tatomos-release-signer\t-\trelease-build,release-sign\tthe signer\n",
            0,
        );
        for (roles, check) in [
            (vec![Role::ReleaseSign], false),
            (vec![Role::ReleaseSign], true),
            (vec![Role::ReleaseBuild, Role::ReleaseSign], false),
        ] {
            let scope = Scope {
                stages: Vec::new(),
                roles,
            };
            let refused =
                setup(directory.path(), check, &scope, &output, &look).expect_err("refused");
            assert!(
                matches!(
                    refused,
                    super::Error::Unbuilt {
                        role: Role::ReleaseSign
                    }
                ),
                "{refused:?}"
            );
            assert!(
                atomos_error::said(&refused).starts_with(
                    "no setup is for release-sign: its host builds nothing and runs nothing of the driver"
                )
            );
        }
        assert!(!directory.path().join("asked").exists());
        assert!(!directory.path().join("bin/atomos-release-signer").exists());
    }

    /// A directory with files of the names `sudo` and `cargo` along a
    /// host's `PATH`, the host's root `/`.
    fn installers() -> (tempfile::TempDir, Host) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        for program in ["sudo", "cargo"] {
            std::fs::write(directory.path().join(program), "").expect("written");
        }
        let host = Host {
            path: vec![directory.path().to_owned()],
            root: PathBuf::from("/"),
            ..Host::default()
        };
        (directory, host)
    }

    /// A setup builds a role's programs as the person into the checkout's
    /// own build directory, and installs them and the jobs as the owner's
    /// steps say -- as root, the accounts before the directories, systemd
    /// read again, the SSH server's configuration checked before it is
    /// reloaded, the triggers enabled and started: every kind lacking at
    /// once.
    ///
    /// Verifies: REQ-CI-381. Technique: scenario. Oracle: specification.
    #[test]
    fn a_setup_s_steps_for_a_role_are_the_commands_the_owner_s_steps_name() {
        let (directory, host) = installers();
        let root = Path::new("/checkout");
        let lacked = lacking_rows(
            "package\tgit\t-\tall\tthe tree\n\
             cargo\tcargo-deny\t0.20.2\tdeps\tlicences\n\
             own\tatomos-release-signer\t-\trelease-sign\tthe signer\n\
             own\tatomos-release-transport\t-\trelease-sign\tthe transport\n\
             job\tatomos-release-fetch.service\t-\trelease-sign\tfetch\n\
             job\tatomos-release-fetch.timer\t-\trelease-sign\tfetch\n\
             job\tatomos-release-sign.path\t-\trelease-sign\tsign\n\
             job\tsysusers.d/atomos-release.conf\t-\trelease-sign\taccounts\n\
             job\ttmpfiles.d/atomos-release-sign.conf\t-\trelease-sign\tdirectories\n\
             job\tsshd_config.d/atomos-release.conf\t-\trelease-build\tthe outbox\n",
        );
        let offered = lacking_rows(
            "device\t/dev/kvm\t-\teffect\tmachines\n\
             placed\t/etc/atomos/release-key\t-\trelease-sign\tthe key\n",
        );
        let of = |kind: Kind| -> Vec<&Tool> {
            lacked
                .iter()
                .map(|lacked| &lacked.tool)
                .filter(|tool| tool.kind == kind)
                .collect()
        };
        let sudo = directory.path().join("sudo").display().to_string();
        let cargo = directory.path().join("cargo").display().to_string();
        assert_eq!(
            super::build(root, &host, &of(Kind::Own))
                .expect("cargo found")
                .map(|step| step.said()),
            Some(format!(
                "{cargo} build --release --locked --target-dir /checkout/target \
                 -p atomos-release-signer -p atomos-release-transport"
            ))
        );
        let install = |mode: &str, from: &str, to: &str| {
            format!("{sudo} install -D -m {mode} -o root -g root /checkout/{from} {to}")
        };
        let job = |from: &str, to: &str| install("0644", &format!("ci/jobs/{from}"), to);
        let said: Vec<String> = steps(root, &host, &of(Kind::Job), &lacked, &offered)
            .expect("sudo and cargo found")
            .iter()
            .map(crate::process::Program::said)
            .collect();
        assert_eq!(
            said,
            [
                format!("{sudo} bash /checkout/ci/host-setup.sh git /dev/kvm"),
                format!("{cargo} install --locked cargo-deny --version 0.20.2"),
                install(
                    "0755",
                    "target/release/atomos-release-signer",
                    "/usr/local/libexec/atomos/atomos-release-signer"
                ),
                install(
                    "0755",
                    "target/release/atomos-release-transport",
                    "/usr/local/libexec/atomos/atomos-release-transport"
                ),
                job(
                    "atomos-release-fetch.service",
                    "/etc/systemd/system/atomos-release-fetch.service"
                ),
                job(
                    "atomos-release-fetch.timer",
                    "/etc/systemd/system/atomos-release-fetch.timer"
                ),
                job(
                    "atomos-release-sign.path",
                    "/etc/systemd/system/atomos-release-sign.path"
                ),
                job(
                    "sysusers.d/atomos-release.conf",
                    "/etc/sysusers.d/atomos-release.conf"
                ),
                job(
                    "tmpfiles.d/atomos-release-sign.conf",
                    "/etc/tmpfiles.d/atomos-release-sign.conf"
                ),
                job(
                    "sshd_config.d/atomos-release.conf",
                    "/etc/ssh/sshd_config.d/atomos-release.conf"
                ),
                format!("{sudo} systemd-sysusers"),
                format!(
                    "{sudo} systemd-tmpfiles --create /etc/tmpfiles.d/atomos-release-sign.conf"
                ),
                format!("{sudo} systemctl daemon-reload"),
                format!("{sudo} sshd -t"),
                format!("{sudo} systemctl reload ssh"),
                format!(
                    "{sudo} systemctl enable --now atomos-release-fetch.timer \
                     atomos-release-sign.path"
                ),
            ]
        );
    }

    /// What a setup runs after it installs a job is done for every job of
    /// the scope, so that a setup a step stopped short of is finished by
    /// the next; nothing is run for what is not lacking, and nothing at
    /// all without `sudo` or `cargo` to be found: a service alone lacking
    /// among a trigger and directories, nothing lacking, no program of the
    /// workspace, no installer along `PATH`.
    ///
    /// Verifies: REQ-CI-381. Technique: partition. Oracle: specification.
    #[test]
    fn a_setup_finishes_every_job_of_its_scope_once_it_installs_one() {
        let (directory, host) = installers();
        let root = Path::new("/checkout");
        let jobs = lacking_rows(
            "job\tatomos-release-sign.service\t-\trelease-sign\tsign\n\
             job\tatomos-release-sign.path\t-\trelease-sign\tsign\n\
             job\ttmpfiles.d/atomos-release-sign.conf\t-\trelease-sign\tdirectories\n",
        );
        let scope: Vec<&Tool> = jobs.iter().map(|lacked| &lacked.tool).collect();
        let service = &jobs[..1];
        let said = |lacked: &[Missing], host: &Host| {
            steps(root, host, &scope, lacked, &[])
                .map(|steps| {
                    steps
                        .iter()
                        .map(crate::process::Program::said)
                        .collect::<Vec<_>>()
                })
                .map_err(|error| atomos_error::said(&error))
        };
        let sudo = directory.path().join("sudo").display().to_string();
        assert_eq!(
            said(service, &host),
            Ok(vec![
                format!(
                    "{sudo} install -D -m 0644 -o root -g root \
                     /checkout/ci/jobs/atomos-release-sign.service \
                     /etc/systemd/system/atomos-release-sign.service"
                ),
                format!(
                    "{sudo} systemd-tmpfiles --create /etc/tmpfiles.d/atomos-release-sign.conf"
                ),
                format!("{sudo} systemctl daemon-reload"),
                format!("{sudo} systemctl enable --now atomos-release-sign.path"),
            ])
        );
        assert_eq!(said(&[], &host), Ok(Vec::new()));
        assert!(
            super::build(root, &host, &[])
                .expect("nothing to build")
                .is_none()
        );
        let bare = Host::default();
        assert_eq!(
            said(service, &bare),
            Err("sudo, which the setup runs, is not found along PATH".to_owned())
        );
        let own = lacking_rows("own\tatomos-release-transport\t-\trelease-sign\tthe transport\n");
        assert_eq!(
            super::build(root, &bare, &[&own[0].tool])
                .map(|_| ())
                .map_err(|error| atomos_error::said(&error)),
            Err("cargo, which the setup runs, is not found along PATH".to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_list_is_read_or_refused_by_its_line(text in "[a-z\\-\\t,#\\n0-9./]{0,200}") {
            match read(&text) {
                Ok(tools) => for tool in tools {
                    prop_assert!(!tool.stages.is_empty() || !tool.roles.is_empty());
                },
                Err(error) => prop_assert!(error.line >= 1),
            }
        }
    }
}
