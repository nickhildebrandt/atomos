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
    /// A target of the pinned toolchain, its standard library added by
    /// rustup as the person (`rustup target add`).
    Target,
    /// A setting of the machine `ci/host-setup.sh` makes.
    Setting,
}

impl Kind {
    /// Every kind, in the order the page lists them.
    pub const ALL: [Self; 6] = [
        Self::Package,
        Self::Cargo,
        Self::Program,
        Self::Device,
        Self::Setting,
        Self::Target,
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
            Self::Target => "target",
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
            Kind::Package | Kind::Program | Kind::Setting => format!("sudo bash {HOST_SETUP}"),
            Kind::Device => "the machine has to offer it: no setup can".to_owned(),
            Kind::Target => format!("rustup target add {}", self.name),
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
            Stage::Budgets,
            Stage::Mutation,
            Stage::Sanitizers,
        ]),
        // The stages that run the crates' tests, the oracles among them:
        // the flakes stage runs the tests in rounds, the budgets stage the
        // absolute budgets' programs it builds as the flakes stage built
        // them, and the mutation stage once
        // on the unchanged workspace -- cargo-mutants' baseline, which
        // fails every mutant of the run where one test fails -- and again
        // for every mutant; the sanitizers' stage those of the crates its
        // decision table chooses, the Desktop's apps among them.
        "tests" => Some(vec![
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Budgets,
            Stage::Mutation,
            Stage::Sanitizers,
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

/// The columns of a row of the list, as its header declares them.
const TOOLS_FORM: atomos_tsv::Form<5> =
    atomos_tsv::Form::new(["kind", "name", "version", "stages", "why"]);

/// The list's text read: its rows, in order. A line that starts with `#`
/// and a blank line are no row.
///
/// # Errors
///
/// A row out of the form: a column missing, empty or one too many, an
/// unknown kind, stage or setting, a cargo program or a program without a
/// version, a name twice.
pub fn read(text: &str) -> Result<Vec<Tool>, Malformed> {
    let mut tools: Vec<Tool> = Vec::new();
    for row in TOOLS_FORM.rows(text) {
        let row = row.map_err(|refused| Malformed {
            line: refused.line,
            why: atomos_error::said(&refused.misfit),
        })?;
        let wrong = |why: String| Malformed {
            line: row.line,
            why,
        };
        let [kind, name, version, stages, why] = &row.values;
        let kind = Kind::ALL
            .into_iter()
            .find(|known| known.word() == *kind)
            .ok_or_else(|| wrong(format!("unknown kind {kind:?}")))?;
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
    /// Its header does not declare the columns a row is read by.
    #[error("{LIST} does not declare the columns a row is read by")]
    Undeclared(#[source] atomos_tsv::Undeclared),
    /// A program the setup runs is not on the machine.
    #[error("{program}, which the setup runs, is not found along PATH")]
    Uninstalled {
        /// Its name.
        program: &'static str,
    },
    /// A program the setup runs could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
}

/// The list in `path`, read.
///
/// # Errors
///
/// It could not be read, is out of its form, or its header declares other
/// columns than a row's.
pub fn read_file(path: &Path) -> Result<Vec<Tool>, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_owned(),
        source,
    })?;
    let tools = read(&text)?;
    TOOLS_FORM.declared(&text).map_err(Error::Undeclared)?;
    Ok(tools)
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
        Kind::Target => target_lacking(&tool.name, host),
    }
}

/// What `host` has instead of the target `target` of the pinned toolchain,
/// where it lacks it: the toolchain's `rustc` -- the one found along
/// `PATH`, rustup's, which picks the pin in the repository -- is asked
/// its sysroot, under which an installed target holds its standard
/// library, `lib/rustlib/<target>/lib`.
fn target_lacking(target: &str, host: &Host) -> Option<String> {
    let Some(rustc) = host.find("rustc") else {
        return Some("rustc is not found along PATH".to_owned());
    };
    match Program::new(&rustc)
        .args(["--print", "sysroot"])
        .output(Duration::from_secs(30))
    {
        Ok(said) if said.exit.success() => {
            let sysroot = PathBuf::from(String::from_utf8_lossy(&said.output).trim());
            let library = sysroot.join("lib/rustlib").join(target).join("lib");
            (!library.is_dir()).then(|| {
                format!(
                    "not installed for the toolchain of {}: no {}",
                    sysroot.display(),
                    library.display()
                )
            })
        }
        Ok(said) => Some(format!(
            "{} --print sysroot ended with status {}",
            rustc.display(),
            said.exit.status()
        )),
        Err(error) => Some(atomos_error::said(&error)),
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

/// `cargo xtask setup`: what this machine lacks of the rows of the list
/// one of `stages` needs installed -- or, `check`, only said. Whether
/// nothing a setup can give is lacking at the end: a device the machine
/// does not offer -- KVM on a machine that boots no virtual machine -- is
/// said, and the stages that need it refuse to start where they are asked.
/// The machine is looked at through `look`, before and again after; the
/// installers, `sudo` and `cargo`, are the ones it finds along its `PATH`,
/// started by their whole path, and `ci/host-setup.sh` is handed the names
/// of the rows it is to set up, and no others.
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
    // What the person installs -- cargo's programs and the toolchain's
    // targets -- and what needs root.
    let personal = |kind: Kind| matches!(kind, Kind::Cargo | Kind::Target);
    if lacked.iter().any(|lacked| !personal(lacked.tool.kind)) {
        // The rows it sets up: what is lacking, and the devices, whose
        // access it gives where it can.
        let names = lacked
            .iter()
            .chain(&offered)
            .filter(|lacked| !personal(lacked.tool.kind))
            .map(|lacked| lacked.tool.name.as_str());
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
    for lacked in lacked
        .iter()
        .filter(|lacked| lacked.tool.kind == Kind::Target)
    {
        steps.push(
            Program::new(found("rustup")?)
                .args(["target", "add", &lacked.tool.name])
                .current_dir(root),
        );
    }
    for step in steps {
        output.note(&format!("running {}", step.said()));
        let exit = step.run_in_place()?;
        if !exit.success() {
            output.error(&format!(
                "{} ended with status {}",
                step.said(),
                exit.status()
            ));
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
            Kind::Program => "Programs a script installs",
            Kind::Device => "Devices",
            Kind::Setting => "Settings",
            Kind::Target => "Targets of the pinned toolchain",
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
                    Kind::Target => "the pin's",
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
        Error, Host, Kind, Linked, Malformed, Tool, installed, lacking, linking, missing, page,
        read, read_file, said_missing, setup,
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
                Stage::Budgets,
                Stage::Mutation,
                Stage::Sanitizers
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
        std::fs::write(
            root.join("ci/tools.tsv"),
            format!("# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n{list}"),
        )
        .expect("written");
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
        // rustc says a sysroot of the checkout's own; rustup adds a
        // target's standard library under it.
        atomos_testkit::executable::write(
            root.join("bin/rustc"),
            format!(
                "#!/bin/sh\necho '{}/sysroot'\nexit {status}\n",
                root.display()
            ),
            0o755,
        );
        atomos_testkit::executable::write(
            root.join("bin/rustup"),
            format!("#!/bin/sh\nmkdir -p \"sysroot/lib/rustlib/$3/lib\"\nexit {status}\n"),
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
                Stage::Budgets,
                Stage::Mutation,
                Stage::Sanitizers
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
    /// baseline and every mutant -- and the sanitizers' stage those its
    /// decision table chooses, so the `tests` group holds them.
    #[test]
    fn the_tests_group_holds_every_stage_that_runs_the_crates_tests() {
        assert_eq!(
            super::words(&super::group("tests").unwrap_or_default()),
            "affected, mechanism, coverage, flakes, budgets, mutation and sanitizers"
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

    /// Verifies: REQ-CI-436. Technique: state transition -- a target
    /// lacking, added, had -- and equivalence partitioning of how its look
    /// fails: no rustc, one that will not start, one that fails. Oracle:
    /// rustup's layout, a target's standard library under the sysroot's
    /// `lib/rustlib/<target>/lib`, and Q-642: the person adds it, never the
    /// root's script.
    #[test]
    fn a_target_of_the_toolchain_is_added_by_rustup_as_the_person() {
        let list = "target\tx86_64-unknown-linux-gnuasan\t-\tsanitizers\tAddressSanitizer\n";
        let tools = read(list).expect("read");
        assert_eq!(tools[0].kind, Kind::Target);
        assert_eq!(
            tools[0].install(),
            "rustup target add x86_64-unknown-linux-gnuasan"
        );
        let output = atomos_output::Output::new(false);
        let (directory, look) = checkout(list, 0);
        let lacked = lacking(&tools, &[Stage::Sanitizers], &look());
        assert_eq!(lacked.len(), 1);
        assert!(
            lacked[0]
                .found
                .starts_with("not installed for the toolchain of "),
            "{}",
            lacked[0].found
        );
        assert!(
            setup(
                directory.path(),
                false,
                &[Stage::Sanitizers],
                &output,
                &look
            )
            .expect("set up")
        );
        assert!(!directory.path().join("asked").exists(), "no root's part");
        assert!(
            directory
                .path()
                .join("sysroot/lib/rustlib/x86_64-unknown-linux-gnuasan/lib")
                .is_dir()
        );
        assert_eq!(lacking(&tools, &[Stage::Sanitizers], &look()), Vec::new());
        // A rustc that fails, one that will not start, and none.
        let (_failing, look_failing) = checkout(list, 1);
        assert!(
            lacking(&tools, &[Stage::Sanitizers], &look_failing())[0]
                .found
                .ends_with("--print sysroot ended with status 1")
        );
        let unstartable = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(unstartable.path().join("rustc"), "not a program").expect("written");
        let found = |path: Vec<PathBuf>| {
            lacking(
                &tools,
                &[Stage::Sanitizers],
                &Host {
                    path,
                    ..Host::default()
                },
            )[0]
            .found
            .clone()
        };
        assert!(found(vec![unstartable.path().to_owned()]).contains("rustc"));
        assert_eq!(found(Vec::new()), "rustc is not found along PATH");
        assert!(page(&tools).contains(
            "## Targets of the pinned toolchain\n\n| Name | Version | Stages | Why |\n| --- | --- | --- | --- |\n\
             | `x86_64-unknown-linux-gnuasan` | the pin's | sanitizers | AddressSanitizer |\n"
        ));
        assert_eq!(
            read("target\tx86_64-unknown-linux-gnuasan\t1.101.0\tsanitizers\twhy\n")
                .map_err(|error| error.why),
            Err("a target row names no version, but -".to_owned())
        );
    }

    #[test]
    fn a_row_out_of_the_form_is_named_by_its_line() {
        let said = |text: &str| read(text).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said("package\tgit\n"),
            Err(
                "ci/tools.tsv, line 1: has no column `version`: write it, a tab before it"
                    .to_owned()
            )
        );
        assert_eq!(
            said("tool\tgit\t-\tall\twhy\n"),
            Err("ci/tools.tsv, line 1: unknown kind \"tool\"".to_owned())
        );
        assert_eq!(
            said("package\t\t-\tall\twhy\n"),
            Err(
                "ci/tools.tsv, line 1: has the column `name` empty: every row writes every column"
                    .to_owned()
            )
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

    /// Verifies: REQ-CI-6087. Technique: partition (the list's header
    /// declaring a row's columns, and another column). Oracle:
    /// specification (CONTRIBUTING §10: a list declares its columns, and
    /// its reader reads them).
    #[test]
    fn the_list_s_header_declares_the_columns_a_row_is_read_by() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("tools.tsv");
        let row = "package\tgit\t-\tall\tthe tree\n";
        std::fs::write(
            &path,
            format!("# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n{row}"),
        )
        .expect("written");
        assert_eq!(read_file(&path).expect("read").len(), 1);
        std::fs::write(
            &path,
            format!("# kind: data\n# columns:\tkind\tname\tversion\twhy\n{row}"),
        )
        .expect("written");
        let refused = read_file(&path).expect_err("other columns");
        assert!(matches!(refused, Error::Undeclared(_)), "{refused:?}");
        assert!(
            atomos_error::said(&refused).starts_with(
                "ci/tools.tsv does not declare the columns a row is read by: declares the \
                 columns `kind name version why`"
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn an_installer_that_will_not_start_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(
            root.join("ci/tools.tsv"),
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
             package\tvim\t-\tall\tan editor\n",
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
                Stage::Budgets,
                Stage::Mutation,
                Stage::Sanitizers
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
