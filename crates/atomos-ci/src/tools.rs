// SPDX-License-Identifier: Apache-2.0

//! What a machine needs to develop and test atomos, in one list,
//! `ci/tools.tsv`: every Debian package, every program installed by cargo
//! or a script of the repository's own, every device and every setting,
//! each with the stages that need it and why (the owner, 2026-12-20;
//! decision 0200).
//!
//! Three things are made of the one list:
//!
//! - **the preflight**: before a run starts any job, every row its stages
//!   need is looked at, and a run that lacks one stops at once, naming
//!   each missing row and how to have it -- never a tool found missing
//!   halfway through a run ([`missing`]);
//! - **the setup**, `cargo xtask setup`: what is missing installed, the
//!   packages, Vale, the devices' access and the settings by
//!   `ci/host-setup.sh` as root -- the one part that needs it -- and the
//!   cargo programs as the person, at the versions the list pins
//!   ([`setup`]);
//! - **the page**, `docs/host-tools.md`, written from it ([`page`]).
//!
//! A row is five fields, tab-separated: its kind, its name, its version or
//! `-`, the stages that need it -- stage names, `all`, `compile` for every
//! stage that compiles, `workspace` for those that compile every crate,
//! the atomos Desktop's among them, and `tests` for the stages that run the
//! tests of crates -- comma-separated, and why.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_debian::status;
use atomos_output::Output;

use crate::model::Stage;
use crate::process::Program;

/// The list, from the repository's root.
pub const LIST: &str = "ci/tools.tsv";

/// The script that installs what needs root.
pub const HOST_SETUP: &str = "ci/host-setup.sh";

/// The page written from the list, from the repository's root.
pub const PAGE: &str = "docs/host-tools.md";

/// A program of the list Debian packages none of, built by the setup from
/// its pinned source release with what Debian packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Built {
    /// The row's name: the program it makes.
    pub name: &'static str,
    /// Where its source release is fetched from.
    pub source: &'static str,
    /// The release's SHA-256, in hexadecimal.
    pub digest: &'static str,
    /// The directory the release unpacks into.
    pub unpacked: &'static str,
    /// The program, in that directory, that builds the program there.
    pub build: &'static str,
    /// What it is handed.
    pub arguments: &'static [&'static str],
}

/// The programs the setup builds from source. `ProVerif` 2.05, the models
/// stage's (CONTRIBUTING §7): its archive's SHA-256 is the one read from
/// what was downloaded on 2026-12-24 and the one opam-repository's entry
/// `packages/proverif/proverif.2.05/opam` gives, the same; GPL-2.0-or-later,
/// a tool of the checks that no release ships; built natively with
/// Debian's OCaml, without its interactive simulator, whose GTK binding
/// Debian does not package for it.
pub const BUILT: [Built; 1] = [Built {
    name: "proverif",
    source: "https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz",
    digest: "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4",
    unpacked: "proverif2.05",
    build: "build",
    arguments: &["-nointeract"],
}];

/// Where the setup builds a program of [`BUILT`], from the repository's
/// root: a directory of its own below the repository's `target/`, whatever
/// `CARGO_TARGET_DIR` says, emptied before each build.
pub const BUILDS: &str = "target/setup";

/// What a row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A Debian package, installed by `ci/host-setup.sh`.
    Package,
    /// A program cargo installs, at the version pinned.
    Cargo,
    /// A program the setup installs at the version pinned: Vale by a
    /// script of the repository, a program of [`BUILT`] built from its
    /// source release.
    Program,
    /// A device the person must be able to read and write.
    Device,
    /// A setting of the machine `ci/host-setup.sh` makes.
    Setting,
}

impl Kind {
    /// Every kind, in the order the page lists them.
    pub const ALL: [Self; 5] = [
        Self::Package,
        Self::Cargo,
        Self::Program,
        Self::Device,
        Self::Setting,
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
        }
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

/// The programs that are asked their version otherwise than by
/// `--version`, each with what they are asked: `ProVerif` knows no
/// `--version`, and names its version in the first line of its help,
/// "Proverif 2.05. Cryptographic protocol verifier, ...".
pub const VERSION_ASKED: [(&str, &str); 1] = [("proverif", "-help")];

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
    /// Its name: a package's, a program's, a device's path, a setting's.
    pub name: String,
    /// The version pinned, where one is.
    pub version: Option<String>,
    /// The stages that need it.
    pub stages: Vec<Stage>,
    /// The stages as the list writes them.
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
            Kind::Program if BUILT.iter().any(|built| built.name == self.name) => {
                "cargo xtask setup".to_owned()
            }
            Kind::Package | Kind::Program | Kind::Setting => format!("sudo bash {HOST_SETUP}"),
            Kind::Device => "the machine has to offer it: no setup can".to_owned(),
        }
    }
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

/// The stages `words` name, comma-separated, each a stage or a group of
/// the list (`all`, `compile`, `workspace`, `tests`): what `setup --for`
/// sets up for, in the pipeline's order, each once.
///
/// # Errors
///
/// A word that names neither.
pub fn scope(words: &str) -> Result<Vec<Stage>, crate::model::Unstaged> {
    let mut named: Vec<Stage> = Vec::new();
    for word in words.split(',') {
        match group(word) {
            Some(stages) => named.extend(stages),
            None => named.push(word.parse::<Stage>()?),
        }
    }
    Ok(Stage::ALL
        .into_iter()
        .filter(|stage| named.contains(stage))
        .collect())
}

/// The list's text read: its rows, in order. A line that starts with `#`
/// and an empty line are no row.
///
/// # Errors
///
/// A row out of the form: not five fields, an unknown kind, stage or
/// setting, a cargo program or a program without a version, a name twice.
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
        let [kind, name, version, stages, why] = fields.as_slice() else {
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
        if kind == Kind::Setting && !SETTINGS.contains(name) {
            return Err(wrong(format!("unknown setting {name:?}")));
        }
        let mut needed: Vec<Stage> = Vec::new();
        for word in stages.split(',') {
            let more = match group(word) {
                Some(stages) => stages,
                None => vec![
                    word.parse::<Stage>()
                        .map_err(|error| wrong(atomos_error::said(&error)))?,
                ],
            };
            for stage in more {
                if !needed.contains(&stage) {
                    needed.push(stage);
                }
            }
        }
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
            stages: needed,
            written: (*stages).to_owned(),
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
    /// A file or directory of a program the setup builds could not be
    /// made, removed or copied.
    #[error("{} could not be made for the setup's build", path.display())]
    Built {
        /// The path.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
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

/// Every row of `tools` one of `stages` needs that `host` lacks, in the
/// list's order: a program's version is asked of the program, all at once.
#[must_use]
pub fn lacking(tools: &[Tool], stages: &[Stage], host: &Host) -> Vec<Missing> {
    let needed: Vec<&Tool> = tools
        .iter()
        .filter(|tool| tool.stages.iter().any(|stage| stages.contains(stage)))
        .collect();
    // Each looked at on a thread of its own, a program's `--version` beside
    // the others'; a look that panicked panics the preflight with it.
    let mut looked: Vec<Option<String>> = vec![None; needed.len()];
    std::thread::scope(|scope| {
        for (found, tool) in looked.iter_mut().zip(&needed) {
            scope.spawn(move || *found = lacks(tool, host));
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

/// What `host` has instead of `tool`, where it lacks it.
fn lacks(tool: &Tool, host: &Host) -> Option<String> {
    match tool.kind {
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
        Kind::Cargo | Kind::Program => {
            let Some(program) = host.find(tool.program()) else {
                return Some("not found along PATH".to_owned());
            };
            let version = tool.version.as_deref().unwrap_or_default();
            // A cargo subcommand is asked as cargo starts it, its
            // subcommand's name first and `CARGO` set: each reads its
            // arguments so, and only so -- cargo-llvm-cov refuses
            // `--version` alone, and cargo-machete, `CARGO` set, takes the
            // first for the name. A program of its own, `bindgen`, is
            // asked `--version` alone, and would take a first word for a
            // header to read.
            let asked = match tool.program().strip_prefix("cargo-") {
                Some(subcommand) if tool.kind == Kind::Cargo => vec![subcommand, "--version"],
                _ => vec![
                    VERSION_ASKED
                        .iter()
                        .find(|(program, _)| *program == tool.program())
                        .map_or("--version", |(_, asked)| asked),
                ],
            };
            let said = Program::new(&program)
                .args(asked)
                .env("CARGO", "cargo")
                .output(Duration::from_secs(30))
                .map(|said| String::from_utf8_lossy(&said.output).trim().to_owned());
            match said {
                // A sentence's full stop after the version is not part of
                // it: "Proverif 2.05.".
                Ok(said)
                    if said
                        .split_whitespace()
                        .any(|word| word == version || word.strip_suffix('.') == Some(version)) =>
                {
                    None
                }
                Ok(said) => Some(format!(
                    "{} says {said:?}, not {version}",
                    program.display()
                )),
                Err(error) => Some(atomos_error::said(&error)),
            }
        }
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

/// Every row of `tools` one of `stages` needs that this machine lacks.
#[must_use]
pub fn missing(tools: &[Tool], stages: &[Stage]) -> Vec<Missing> {
    lacking(tools, stages, &Host::this())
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

/// What `host` lacks of the rows of `tools` one of `stages` needs, parted
/// into what a setup can give it and the devices only the machine can
/// offer.
fn parted(tools: &[Tool], stages: &[Stage], host: &Host) -> (Vec<Missing>, Vec<Missing>) {
    lacking(tools, stages, host)
        .into_iter()
        .partition(|lacked| lacked.tool.kind != Kind::Device)
}

/// Whether `tool` is no program of [`BUILT`], which `ci/host-setup.sh`
/// does not set up.
fn unbuilt(tool: &Tool) -> bool {
    !(tool.kind == Kind::Program && BUILT.iter().any(|built| built.name == tool.name))
}

/// `step` run where the person sees it, said first: whether it ended
/// with status 0, a failure said.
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

/// The directory cargo installs programs into: `$CARGO_HOME/bin`, or
/// `~/.cargo/bin`.
fn cargo_bin() -> PathBuf {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    std::env::var_os("CARGO_HOME")
        .map_or_else(|| home.join(".cargo"), PathBuf::from)
        .join("bin")
}

/// `built` built in `builds/<name>`, a directory emptied first, and its
/// program put into `bin`: the release fetched with curl, held to its
/// SHA-256 by `sha256sum` -- the setup chooses no cryptography of its own
/// (CONTRIBUTING §4) -- and refused where a byte differs, unpacked by tar
/// and built by its own command with what the machine has; each program
/// found along `PATH` by `found`. Whether it was put there, a failed step
/// said.
///
/// # Errors
///
/// A directory or file could not be made or copied, or a program not
/// found or started.
pub fn built(
    built: &Built,
    builds: &Path,
    bin: &Path,
    found: &dyn Fn(&'static str) -> Result<PathBuf, Error>,
    output: &Output,
) -> Result<bool, Error> {
    let made = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Built { path, source }
    };
    let directory = builds.join(built.name);
    if directory.exists() {
        std::fs::remove_dir_all(&directory).map_err(made(&directory))?;
    }
    let unpacked = directory.join("unpacked");
    std::fs::create_dir_all(&unpacked).map_err(made(&unpacked))?;
    let archive = directory.join("release.tar.gz");
    let digests = directory.join("release.sha256");
    std::fs::write(
        &digests,
        format!("{}  {}\n", built.digest, archive.display()),
    )
    .map_err(made(&digests))?;
    let fetched = Program::new(found("curl")?)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--output",
        ])
        .arg(&archive)
        .arg(built.source);
    let held = Program::new(found("sha256sum")?)
        .args(["--check", "--status"])
        .arg(&digests);
    let unpacking = Program::new(found("tar")?)
        .args(["--extract", "--gzip", "--file"])
        .arg(&archive)
        .arg("--directory")
        .arg(&unpacked);
    let source = unpacked.join(built.unpacked);
    let building = Program::new(source.join(built.build))
        .args(built.arguments.iter().copied())
        .current_dir(&source);
    let refused = format!(
        "the archive at {} is not the one pinned (SHA-256 {}): nothing is built",
        built.source, built.digest
    );
    for (step, why) in [
        (&fetched, None),
        (&held, Some(refused)),
        (&unpacking, None),
        (&building, None),
    ] {
        if !ran(step, output)? {
            if let Some(why) = why {
                output.error(&why);
            }
            return Ok(false);
        }
    }
    std::fs::create_dir_all(bin).map_err(made(bin))?;
    let program = bin.join(built.name);
    std::fs::copy(source.join(built.name), &program).map_err(made(&program))?;
    output.note(&format!("{} put into {}", built.name, bin.display()));
    Ok(true)
}

/// `cargo xtask setup`: what this machine lacks of the rows of the list
/// one of `stages` needs installed -- or, `check`, only said. Whether
/// nothing a setup can give is lacking at the end: a device the machine
/// does not offer -- KVM on a machine that boots no virtual machine -- is
/// said, and the stages that need it refuse to start where they are asked.
/// The machine is looked at through `look`, before and again after; the
/// installers, `sudo` and `cargo`, are the ones it finds along its `PATH`,
/// started by their whole path, and `ci/host-setup.sh` is handed the names
/// of the rows it is to set up, and no others; a program of [`BUILT`] is
/// built after it, as the person, and put beside the programs cargo
/// installs ([`built`]).
///
/// # Errors
///
/// The list could not be read, or an installer could not be found or
/// started.
pub fn setup(
    root: &Path,
    check: bool,
    stages: &[Stage],
    output: &Output,
    look: &dyn Fn() -> Host,
) -> Result<bool, Error> {
    let tools = read_file(&root.join(LIST))?;
    let host = look();
    let (lacked, offered) = parted(&tools, stages, &host);
    if !offered.is_empty() {
        output.note(&listed(
            "this machine does not offer what no setup can give it, and the stages that need it do not start here:",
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
    let found = |program: &'static str| host.find(program).ok_or(Error::Uninstalled { program });
    let mut steps: Vec<Program> = Vec::new();
    // The rows the script sets up: what is lacking, and the devices, whose
    // access it gives where it can; a program the setup builds is none of
    // them. Where none is left the script is not started: handed no name,
    // it would set up every row.
    let mut names: Vec<&str> = lacked
        .iter()
        .filter(|lacked| lacked.tool.kind != Kind::Cargo && unbuilt(&lacked.tool))
        .map(|lacked| lacked.tool.name.as_str())
        .collect();
    if !names.is_empty() {
        names.extend(offered.iter().map(|offered| offered.tool.name.as_str()));
        steps.push(
            Program::new(found("sudo")?)
                .arg("bash")
                .arg(root.join(HOST_SETUP))
                .args(names)
                .current_dir(root),
        );
    }
    for lacked in lacked
        .iter()
        .filter(|lacked| lacked.tool.kind == Kind::Cargo)
    {
        steps.push(
            Program::new(found("cargo")?)
                .args(["install", "--locked", &lacked.tool.name, "--version"])
                .arg(lacked.tool.version.as_deref().unwrap_or_default())
                .current_dir(root),
        );
    }
    for step in steps {
        if !ran(&step, output)? {
            return Ok(false);
        }
    }
    for built in BUILT
        .iter()
        .filter(|built| lacked.iter().any(|lacked| lacked.tool.name == built.name))
    {
        if !self::built(built, &root.join(BUILDS), &cargo_bin(), &found, output)? {
            return Ok(false);
        }
    }
    let (left, _) = parted(&tools, stages, &look());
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
         the one part that needs it, and the programs cargo installs as the person, \
         at the versions pinned below. `cargo xtask setup --check` only says what is \
         missing. `--for` names the stages or groups to set up for -- `--for package` \
         what building and packaging atomos needs, as the README does -- and none, \
         every stage. Every run of `cargo xtask ci` looks first at what its stages need, \
         and starts no job on a machine that lacks any of it. A device only the \
         machine can offer is said by the setup, and the stages that need it do not \
         start without it.\n\n",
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
    for kind in Kind::ALL {
        let rows: Vec<&Tool> = tools.iter().filter(|tool| tool.kind == kind).collect();
        if rows.is_empty() {
            continue;
        }
        let heading = match kind {
            Kind::Package => "Debian's packages",
            Kind::Cargo => "Programs cargo installs",
            Kind::Program => "Programs the setup installs",
            Kind::Device => "Devices",
            Kind::Setting => "Settings",
        };
        let _ = write!(
            page,
            "\n## {heading}\n\n| Name | Version | Stages | Why |\n| --- | --- | --- | --- |\n"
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
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::{
        BUILT, Built, Host, Kind, Linked, Malformed, Tool, built, installed, lacking, linking,
        missing, page, read, said_missing, setup,
    };
    use crate::model::Stage;

    const LIST: &str = "# kind\tname\tversion\tstages\twhy\n\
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
        let (directory, look) = checkout(list, 0);
        assert!(
            !setup(directory.path(), true, &Stage::ALL, &output, &look).expect("looked"),
            "only said"
        );
        assert!(
            !directory.path().join("asked").exists(),
            "nothing installed by --check"
        );
        assert!(setup(directory.path(), false, &Stage::ALL, &output, &look).expect("set up"));
        assert!(
            directory.path().join("asked").exists(),
            "the root's part ran"
        );
        assert!(
            directory.path().join("bin/cargo-deny").exists(),
            "cargo installed its tool"
        );
        assert!(
            setup(directory.path(), false, &Stage::ALL, &output, &look).expect("again"),
            "nothing left, KVM said only"
        );
        // Only a cargo tool lacking: no root asked for.
        let (directory, look) = checkout("cargo\tcargo-deny\t0.20.2\tdeps\tlicences\n", 0);
        assert!(setup(directory.path(), false, &Stage::ALL, &output, &look).expect("set up"));
        assert!(
            !directory.path().join("asked").exists(),
            "root not asked for a cargo tool"
        );
        // An installer that fails stops the setup.
        let (directory, look) = checkout(list, 1);
        assert!(!setup(directory.path(), false, &Stage::ALL, &output, &look).expect("ran"));
        // One that ends well, and gives nothing: still lacking.
        let (directory, look) = checkout("package\tvim\t-\tall\tan editor\n", 0);
        assert!(!setup(directory.path(), false, &Stage::ALL, &output, &look).expect("ran"));
        // No sudo to be found, or no list.
        let bare = || Host::default();
        assert_eq!(
            setup(directory.path(), false, &Stage::ALL, &output, &bare)
                .map_err(|error| atomos_error::said(&error)),
            Err("sudo, which the setup runs, is not found along PATH".to_owned())
        );
        assert!(
            setup(
                &directory.path().join("nowhere"),
                false,
                &Stage::ALL,
                &output,
                &bare
            )
            .is_err()
        );
    }

    #[test]
    fn a_setup_s_scope_is_read_from_stages_and_groups() {
        assert_eq!(super::scope("package"), Ok(vec![Stage::Package]));
        assert_eq!(
            super::scope("coverage,tests,docs"),
            Ok(vec![
                Stage::Docs,
                Stage::Affected,
                Stage::Mechanism,
                Stage::Coverage,
                Stage::Flakes,
                Stage::Mutation
            ])
        );
        assert_eq!(super::scope("all"), Ok(Stage::ALL.to_vec()));
        assert_eq!(
            super::scope("package,pakage").map_err(|error| error.to_string()),
            Err("unknown stage: pakage".to_owned())
        );
        assert!(super::scope("").is_err());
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
        assert!(!setup(directory.path(), false, &[Stage::Package], &output, &look).expect("ran"));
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
            Err("ci/tools.tsv, line 1: unknown stage: lnt".to_owned())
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
            &Stage::ALL,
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
            lacking(&tools, &[Stage::Affected], &host)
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
            lacking(&tools, &[Stage::Affected], &Host::default())[0].found,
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
        assert_eq!(missing(&[], &Stage::ALL), []);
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
        let lacked = lacking(&tools, &[Stage::Docs], &host);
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
        assert_eq!(lacking(&tools, &[Stage::Deps], &host), []);
        let older = read("cargo\tbindgen-cli\t0.72.1\tdeps\tthe binding\n").expect("a row");
        let lacked = lacking(&older, &[Stage::Deps], &host);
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

    /// Each program the setup builds is a program row of the repository's
    /// list, its release that row's version, and is set up by the setup.
    #[test]
    fn a_program_built_from_source_is_a_row_of_the_list_at_its_version() {
        let list =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv"))
                .expect("the list");
        let tools = read(&list).expect("read");
        for built in BUILT {
            let row = tools
                .iter()
                .find(|tool| tool.name == built.name)
                .expect("its row");
            assert_eq!(row.kind, Kind::Program);
            let version = row.version.as_deref().expect("a version");
            assert!(
                built
                    .source
                    .ends_with(&format!("{}{version}.tar.gz", built.name))
            );
            assert_eq!(built.unpacked, format!("{}{version}", built.name));
            assert_eq!(built.digest.len(), 64);
            assert_ne!(built.build, "");
            assert_eq!(row.install(), "cargo xtask setup");
        }
    }

    /// Verifies: REQ-CI-676. Technique:
    /// fault injection, a release whose digest differs. Oracle:
    /// specification -- the release held to its SHA-256, unpacked, built by
    /// its own command and its program put into the directory; an archive
    /// whose digest differs builds nothing and puts nothing there.
    #[test]
    fn a_program_is_built_from_its_release_only_where_the_release_is_the_one_pinned() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        // A release of the test's own: its build writes the program.
        let release = root.join("release");
        std::fs::create_dir_all(release.join("tool1.0")).expect("made");
        atomos_testkit::executable::write(
            release.join("tool1.0/build"),
            "#!/bin/sh\n[ \"$1\" = -quiet ] && printf '#!/bin/sh\\necho tool 1.0\\n' > tool && chmod 755 tool\n",
            0o755,
        );
        let archive = root.join("tool1.0.tar.gz");
        let run = |program: &str, arguments: &[&std::ffi::OsStr]| {
            atomos_testkit::run::Run::new(program)
                .args(arguments)
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("run")
        };
        let tarred = run(
            "tar",
            &[
                "--create".as_ref(),
                "--gzip".as_ref(),
                "--file".as_ref(),
                archive.as_os_str(),
                "--directory".as_ref(),
                release.as_os_str(),
                "tool1.0".as_ref(),
            ],
        );
        assert!(tarred.status.success());
        let digest = run("sha256sum", &[archive.as_os_str()]);
        let digest = String::from_utf8_lossy(&digest.stdout)[..64].to_owned();
        // A curl of the test's own: it hands over the release, whatever
        // it is asked for.
        let programs = root.join("programs");
        std::fs::create_dir_all(&programs).expect("made");
        atomos_testkit::executable::write(
            programs.join("curl"),
            format!(
                "#!/bin/sh\nwhile [ \"$1\" != --output ]; do shift; done\ncp '{}' \"$2\"\n",
                archive.display()
            ),
            0o755,
        );
        let found = |program: &'static str| -> Result<std::path::PathBuf, super::Error> {
            if program == "curl" {
                Ok(programs.join("curl"))
            } else {
                Ok(std::path::PathBuf::from(program))
            }
        };
        let pinned = |digest: String| Built {
            name: "tool",
            source: "the release",
            digest: Box::leak(digest.into_boxed_str()),
            unpacked: "tool1.0",
            build: "build",
            arguments: &["-quiet"],
        };
        let output = atomos_output::Output::new(false);
        let bin = root.join("bin");
        let builds = root.join("builds");
        let differing = pinned("0".repeat(64));
        assert!(!built(&differing, &builds, &bin, &found, &output).expect("ran"));
        assert!(!bin.join("tool").exists(), "nothing is put there");
        assert!(built(&pinned(digest), &builds, &bin, &found, &output).expect("ran"));
        let said = run(&bin.join("tool").to_string_lossy(), &[]);
        assert_eq!(String::from_utf8_lossy(&said.stdout), "tool 1.0\n");
        // Where its directory cannot be made, nothing is fetched.
        let file = root.join("file");
        std::fs::write(&file, "x").expect("written");
        let unmade = built(&differing, &file.join("builds"), &bin, &found, &output);
        assert!(
            matches!(&unmade, Err(super::Error::Built { path, .. }) if path.starts_with(&file)),
            "{unmade:?}"
        );
    }

    /// Verifies: REQ-CI-676. Technique: fault injection. Oracle:
    /// specification -- a program the setup builds is built after the root's
    /// part, which is not started for it alone, and a build that fails stops
    /// the setup.
    #[test]
    fn a_setup_lacking_a_built_program_builds_it_and_starts_no_script_for_it() {
        let (directory, look) = checkout("program\tproverif\t2.05\tmodels\tthe models\n", 0);
        let root = directory.path();
        // A curl that fails: the release cannot be fetched.
        for (program, status) in [("curl", 1), ("sha256sum", 0), ("tar", 0)] {
            atomos_testkit::executable::write(
                root.join("bin").join(program),
                format!("#!/bin/sh\nexit {status}\n"),
                0o755,
            );
        }
        let output = atomos_output::Output::new(false);
        assert!(!setup(root, false, &[Stage::Models], &output, &look).expect("ran"));
        assert!(!root.join("asked").exists(), "no script started for it");
        assert!(root.join("target/setup/proverif/unpacked").is_dir());
    }

    /// `ProVerif` knows no `--version`: it is asked `-help`, whose first
    /// line names its version before a full stop, which is not part of it.
    #[test]
    fn a_program_that_names_its_version_in_its_help_is_asked_for_its_help() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::executable::write(
            directory.path().join("proverif"),
            "#!/bin/sh\n[ \"$#:$1\" = '1:-help' ] && echo 'Proverif 2.05. Cryptographic protocol verifier'\n",
            0o755,
        );
        let host = Host {
            path: vec![directory.path().to_owned()],
            ..Host::default()
        };
        let tools = read("program\tproverif\t2.05\tmodels\tthe models\n").expect("a row");
        assert_eq!(lacking(&tools, &[Stage::Models], &host), []);
        let older = read("program\tproverif\t2.04\tmodels\tthe models\n").expect("a row");
        let lacked = lacking(&older, &[Stage::Models], &host);
        assert!(
            lacked[0]
                .found
                .ends_with("says \"Proverif 2.05. Cryptographic protocol verifier\", not 2.04"),
            "{lacked:?}"
        );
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
        program(
            directory.path(),
            "proverif",
            "Proverif 2.05. Cryptographic protocol verifier",
        );
        let tools = read(LIST).expect("read");
        let host = Host {
            packages: BTreeSet::from(["git".to_owned()]),
            path: vec![PathBuf::from("/nonexistent"), directory.path().to_owned()],
            user: "nick".to_owned(),
            subordinate: ("nick:100000:65536\n".to_owned(), "other:1:2\n".to_owned()),
            perf: Some(3),
            ..Host::default()
        };
        assert_eq!(lacking(&tools, &[Stage::Deps, Stage::Format], &host), []);
        // A status that does not read lacks every package, and says why.
        let unread = Host {
            unread: installed("Package: git\n").err(),
            ..host.clone()
        };
        let lacked = lacking(&tools, &[Stage::Deps, Stage::Format], &unread);
        assert!(
            lacked
                .iter()
                .any(|missing| missing.found.starts_with("dpkg's status does not read")),
            "{lacked:?}"
        );
        let lacked = lacking(&tools, &Stage::ALL, &host);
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
        let lacked = lacking(&tools, &[Stage::Deps, Stage::Effect], &bare);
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
            written: "effect".to_owned(),
            why: "machines".to_owned(),
        };
        let lacked = lacking(&[device], &[Stage::Effect], &bare);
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
        assert!(written.contains("\n## Debian's packages\n\n| Name | Version | Stages | Why |\n| --- | --- | --- | --- |\n| `git` | Debian 13's | all | the tree is read through it |\n"), "{written}");
        assert!(
            written.contains("| `vale` | 3.31.0 | docs, docbuild | the manual's style |"),
            "{written}"
        );
        assert!(!page(&[]).contains("##"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_list_is_read_or_refused_by_its_line(text in "[a-z\\-\\t,#\\n0-9./]{0,200}") {
            match read(&text) {
                Ok(tools) => for tool in tools { prop_assert!(!tool.stages.is_empty()); },
                Err(error) => prop_assert!(error.line >= 1),
            }
        }
    }
}
